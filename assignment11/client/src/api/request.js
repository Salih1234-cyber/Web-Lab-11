const BASE_URL = import.meta.env.VITE_API_URL;
let getToken = () => null;
let onUnauthorized = null;

export function configureRequest({ tokenGetter, unauthorizedHandler }) {
  getToken = tokenGetter;
  onUnauthorized = unauthorizedHandler;
}

export async function request(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${BASE_URL}${path}`, { ...options, headers });
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));

  if (res.status === 401 && token && onUnauthorized) {
    onUnauthorized("Your session has expired");
  }
  if (!res.ok) throw new Error(data?.error || `Request failed (${res.status})`);
  return data;
}