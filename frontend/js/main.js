(function () {
  AppState.init();

  const loginScreen = document.getElementById('login-screen');
  const appShell = document.getElementById('app-shell');
  const loginForm = document.getElementById('login-form');
  const loginError = document.getElementById('login-error');

  function showApp() {
    loginScreen.hidden = true;
    appShell.hidden = false;
    document.getElementById('user-email').textContent = AppState.user?.email || '—';
    SocketClient.connect();
    Router.init();
  }

  function showLogin() {
    loginScreen.hidden = false;
    appShell.hidden = true;
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginError.hidden = true;
    const email = document.getElementById('login-email').value.trim();
    const password = document.getElementById('login-password').value;
    const submitBtn = loginForm.querySelector('button[type="submit"]');
    submitBtn.disabled = true;
    try {
      const res = await API.login(email, password);
      AppState.setSession(res.token, res.user);
      showApp();
      if (!window.location.hash) window.location.hash = '#/overview';
      else Router.handle();
    } catch (err) {
      loginError.textContent = err.message;
      loginError.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById('logout-btn').addEventListener('click', () => {
    AppState.clearSession();
    if (SocketClient.socket) { SocketClient.socket.disconnect(); SocketClient.socket = null; }
    window.location.hash = '';
    showLogin();
  });

  if (AppState.isAuthenticated()) {
    showApp();
  } else {
    showLogin();
  }
})();
