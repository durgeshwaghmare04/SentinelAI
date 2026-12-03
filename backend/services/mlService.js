/**
 * SentinelAI+ — ML service.
 * Spawns the Python prediction pipeline (ml/prediction/predict.py) once per
 * batch of traffic records, rather than once per record, to keep process
 * spawn overhead sane for dataset-mode ingestion of thousands of rows.
 */
const { spawn } = require('child_process');
const path = require('path');

const PYTHON_BIN = process.env.PYTHON_BIN
  ? path.resolve(process.cwd(), process.env.PYTHON_BIN)
  : 'python3';
const PREDICT_SCRIPT = path.join(__dirname, '..', '..', 'ml', 'prediction', 'predict.py');

/**
 * @param {Array<Object>} records - raw traffic feature records
 * @returns {Promise<Array<Object>>} one prediction object per input record,
 *   or {error:"model_not_trained", index} if models aren't trained yet.
 */
function predictBatch(records) {
  return new Promise((resolve, reject) => {
    if (!records || records.length === 0) return resolve([]);

    const proc = spawn(PYTHON_BIN, [PREDICT_SCRIPT]);
    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', (d) => { stdout += d.toString(); });
    proc.stderr.on('data', (d) => { stderr += d.toString(); });

    proc.on('error', (err) => {
      reject(new Error(`Failed to start Python ML process (${PYTHON_BIN}): ${err.message}`));
    });

    proc.on('close', (code) => {
      if (code !== 0) {
        return reject(new Error(`ML prediction process exited with code ${code}: ${stderr}`));
      }
      try {
        const parsed = JSON.parse(stdout);
        resolve(parsed);
      } catch (e) {
        reject(new Error(`Failed to parse ML process output: ${e.message}\nRaw: ${stdout}\nStderr: ${stderr}`));
      }
    });

    proc.stdin.write(JSON.stringify(records));
    proc.stdin.end();
  });
}

/**
 * Runs a python script (used for training / dataset generation) and returns
 * parsed JSON stdout. Streams stderr straight to the server console so
 * training progress/errors are visible.
 */
function runPythonScript(scriptPath, args = []) {
  return new Promise((resolve, reject) => {
    const proc = spawn(PYTHON_BIN, [scriptPath, ...args]);
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (d) => { stdout += d.toString(); });
    proc.stderr.on('data', (d) => {
      stderr += d.toString();
      process.stderr.write(`[ml] ${d}`);
    });
    proc.on('error', (err) => reject(err));
    proc.on('close', (code) => {
      if (code !== 0) return reject(new Error(`Script ${scriptPath} exited ${code}: ${stderr}`));
      try {
        resolve(JSON.parse(stdout));
      } catch (e) {
        resolve({ raw: stdout }); // some scripts print human text, not JSON
      }
    });
  });
}

function modelsExist() {
  const fs = require('fs');
  const modelsDir = path.join(__dirname, '..', '..', 'ml', 'models');
  return (
    fs.existsSync(path.join(modelsDir, 'random_forest.joblib')) &&
    fs.existsSync(path.join(modelsDir, 'isolation_forest.joblib'))
  );
}

module.exports = { predictBatch, runPythonScript, modelsExist, PYTHON_BIN, PREDICT_SCRIPT };
