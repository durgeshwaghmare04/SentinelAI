/**
 * Thin fetch wrapper: attaches the JWT, handles JSON parsing and 401s.
 */
const API = (() => {
  const BASE = '/api';

  function getToken() {
    return localStorage.getItem('sentinelai_token');
  }

  async function request(method, path, body, isForm = false) {
    const headers = {};
    const token = getToken();
    if (token) headers['Authorization'] = `Bearer ${token}`;
    if (!isForm && body !== undefined) headers['Content-Type'] = 'application/json';

    const res = await fetch(BASE + path, {
      method,
      headers,
      body: body === undefined ? undefined : (isForm ? body : JSON.stringify(body)),
    });

    if (res.status === 401 && path !== '/auth/login') {
      localStorage.removeItem('sentinelai_token');
      localStorage.removeItem('sentinelai_user');
      window.location.reload();
      throw new Error('Session expired');
    }

    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();

    if (!res.ok) {
      const message = (data && data.error) || `Request failed (${res.status})`;
      throw new Error(message);
    }
    return data;
  }

  return {
    get: (path) => request('GET', path),
    post: (path, body) => request('POST', path, body ?? {}),
    postForm: (path, formData) => request('POST', path, formData, true),
    login: (email, password) => request('POST', '/auth/login', { email, password }),
  };
})();
