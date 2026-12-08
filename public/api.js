export const state = {
  session: sessionStorage.getItem('keym_session') || '',
  status: null,
  items: []
};

export const $ = id => document.getElementById(id);

export function showToast(message, kind = 'ok') {
  const el = document.createElement('div');
  el.className = `toast ${kind === 'err' ? 'toast-err' : 'toast-ok'}`;
  el.textContent = message;
  $('toast-container').appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

let currentRequest = new AbortController();
let requestEpoch = 0;

export const sessionEvents = { onLocked: () => {}, onUnauthorized: () => {} };

/** Lets work that starts before an API call observe session invalidation. */
export function getSessionSignal() {
  return currentRequest.signal;
}

/** Discards pending responses from the previous unlocked session. */
export function invalidateRequests() {
  requestEpoch++;
  currentRequest.abort();
  currentRequest = new AbortController();
}

export function setSession(session) {
  state.session = session;
  if (session) sessionStorage.setItem("keym_session", session);
  else sessionStorage.removeItem("keym_session");
}

/** Calls the local authenticated API and rejects responses from a cleared view. */
export async function api(path, body) {
  const epoch = requestEpoch;
  const headers = state.session ? { Authorization: "Bearer " + state.session } : {};
  const options = { method: body === undefined ? "GET" : "POST", headers, signal: currentRequest.signal };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (epoch !== requestEpoch) throw new DOMException("会话状态已更新", "AbortError");
  if (response.ok) return data;
  if (response.status === 401 && data.code === "session_required") {
    setSession("");
    sessionEvents.onUnauthorized(data.error);
  } else if (response.status === 423 && data.code === "vault_locked") {
    sessionEvents.onLocked();
  }
  throw Object.assign(new Error(data.error || "请求失败 (" + response.status + ")"), { code: data.code });
}
