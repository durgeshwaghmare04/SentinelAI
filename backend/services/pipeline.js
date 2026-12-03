/**
 * SentinelAI+ — Detection pipeline.
 *
 * Implements the architecture from docs/architecture.md end to end:
 *   traffic_events -> feature extraction (already done on insert) ->
 *   ML prediction (RF + IF) -> threat intel enrichment -> threat scoring ->
 *   DTCL threshold check -> alert generation -> WebSocket broadcast.
 *
 * An alert is generated when EITHER:
 *   (a) the Random Forest predicts a non-BENIGN category with confidence
 *       at or above that category's current DTCL threshold, OR
 *   (b) the Isolation Forest flags the flow as anomalous (is_anomaly) even
 *       though RF called it BENIGN — filed under "UNKNOWN ANOMALY" using
 *       that category's own DTCL threshold against the anomaly score.
 * This directly reflects "Hybrid ML Detection Engine" + "DTCL" from the brief.
 */
const db = require('../db/database');
const { predictBatch } = require('./mlService');
const { enrichIp } = require('./threatIntel');
const { computeThreatScore } = require('./threatScoring');

const insertTraffic = db.prepare(`
  INSERT INTO traffic_events
    (timestamp, source_ip, destination_ip, source_port, destination_port, protocol,
     packet_length, flow_duration, packet_count, byte_count, packet_rate,
     bytes_per_second, tcp_flags, extracted_features, data_source, batch_id, processed)
  VALUES (@timestamp, @source_ip, @destination_ip, @source_port, @destination_port, @protocol,
     @packet_length, @flow_duration, @packet_count, @byte_count, @packet_rate,
     @bytes_per_second, @tcp_flags, @extracted_features, @data_source, @batch_id, 0)
`);

const markProcessed = db.prepare('UPDATE traffic_events SET processed = 1 WHERE id = ?');

const insertAlert = db.prepare(`
  INSERT INTO alerts
    (traffic_event_id, source_ip, destination_ip, attack_type, rf_prediction, rf_confidence,
     anomaly_score, is_anomaly, model_prediction, confidence, threat_score, severity,
     explanation, data_source, status)
  VALUES (@traffic_event_id, @source_ip, @destination_ip, @attack_type, @rf_prediction, @rf_confidence,
     @anomaly_score, @is_anomaly, @model_prediction, @confidence, @threat_score, @severity,
     @explanation, @data_source, 'open')
`);

function getThreshold(category) {
  const row = db.prepare('SELECT current_threshold FROM dtcl_state WHERE attack_category = ?').get(category);
  return row ? row.current_threshold : 0.70;
}

/**
 * @param {Array<Object>} records - raw traffic records with the feature schema fields
 * @param {'live'|'dataset'} dataSource
 * @param {string} batchId
 * @param {import('socket.io').Server} [io] - optional; emits real-time events when provided
 * @returns {Promise<{inserted:number, alerts:number}>}
 */
async function processTrafficBatch(records, dataSource, batchId, io) {
  if (!records || records.length === 0) return { inserted: 0, alerts: 0 };

  const trafficIds = [];
  const insertTx = db.transaction((rows) => {
    for (const r of rows) {
      const features = {
        protocol: r.protocol, source_port: r.source_port, destination_port: r.destination_port,
        packet_length: r.packet_length, flow_duration: r.flow_duration, packet_count: r.packet_count,
        byte_count: r.byte_count, packet_rate: r.packet_rate, bytes_per_second: r.bytes_per_second,
        tcp_flags: r.tcp_flags,
      };
      const info = insertTraffic.run({
        timestamp: r.timestamp || new Date().toISOString(),
        source_ip: r.source_ip, destination_ip: r.destination_ip,
        source_port: r.source_port ?? null, destination_port: r.destination_port ?? null,
        protocol: r.protocol ?? null, packet_length: r.packet_length ?? null,
        flow_duration: r.flow_duration ?? null, packet_count: r.packet_count ?? null,
        byte_count: r.byte_count ?? null, packet_rate: r.packet_rate ?? null,
        bytes_per_second: r.bytes_per_second ?? null, tcp_flags: r.tcp_flags ?? null,
        extracted_features: JSON.stringify(features),
        data_source: dataSource, batch_id: batchId,
      });
      trafficIds.push(info.lastInsertRowid);
    }
  });
  insertTx(records);

  if (io) io.emit('traffic:ingested', { count: records.length, batchId, dataSource });

  let predictions;
  try {
    predictions = await predictBatch(records);
  } catch (err) {
    console.error('ML prediction failed:', err.message);
    return { inserted: records.length, alerts: 0, mlError: err.message };
  }

  let alertCount = 0;

  for (let i = 0; i < records.length; i++) {
    const trafficId = trafficIds[i];
    const pred = predictions[i];

    if (!pred || pred.error === 'model_not_trained') {
      continue; // no models yet — traffic is stored, but nothing to alert on
    }

    const category = pred.rf_prediction !== 'BENIGN' ? pred.rf_prediction : 'UNKNOWN ANOMALY';
    const threshold = getThreshold(category);

    const attackAboveThreshold = pred.rf_prediction !== 'BENIGN' && pred.rf_confidence >= threshold;
    const anomalyAboveThreshold = pred.rf_prediction === 'BENIGN' && pred.is_anomaly && pred.anomaly_score >= threshold;

    markProcessed.run(trafficId);

    if (!attackAboveThreshold && !anomalyAboveThreshold) continue;

    // Threat intel enrichment (cached; gracefully degrades if unreachable)
    let intel;
    try {
      intel = await enrichIp(records[i].source_ip);
    } catch {
      intel = { reputation: 'unavailable' };
    }

    const attackType = attackAboveThreshold ? pred.rf_prediction : 'UNKNOWN ANOMALY';
    const scoring = computeThreatScore({
      sourceIp: records[i].source_ip,
      rfPrediction: attackType,
      rfConfidence: pred.rf_confidence,
      anomalyScore: pred.anomaly_score,
      reputation: intel?.reputation,
    });

    const alertRow = {
      traffic_event_id: trafficId,
      source_ip: records[i].source_ip,
      destination_ip: records[i].destination_ip,
      attack_type: attackType,
      rf_prediction: pred.rf_prediction,
      rf_confidence: pred.rf_confidence,
      anomaly_score: pred.anomaly_score,
      is_anomaly: pred.is_anomaly ? 1 : 0,
      model_prediction: attackAboveThreshold ? 'random_forest' : 'isolation_forest',
      confidence: attackAboveThreshold ? pred.rf_confidence : pred.anomaly_score,
      threat_score: scoring.score,
      severity: scoring.severity,
      explanation: JSON.stringify({
        top_features: pred.top_features,
        summary: pred.explanation_summary,
        scoring_breakdown: scoring.breakdown,
      }),
      data_source: dataSource,
    };

    const info = insertAlert.run(alertRow);
    alertCount++;

    if (io) {
      io.emit('alert:new', { id: info.lastInsertRowid, ...alertRow });
      io.emit('dashboard:stats_update');
    }
  }

  return { inserted: records.length, alerts: alertCount };
}

module.exports = { processTrafficBatch };
