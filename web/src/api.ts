export async function api<T = unknown>(path: string, method = "GET", data?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: data === undefined ? undefined : { "content-type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
    credentials: "same-origin",
  });
  if (res.status === 401 && path !== "/api/session") {
    // session expired: reload so the app shows the login screen
    location.reload();
  }
  const text = await res.text();
  const payload = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error((payload as { error?: string }).error || `请求失败（${res.status}）`);
  return payload as T;
}
