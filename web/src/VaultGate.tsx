import { useState } from "react";
import { Lock, LogOut } from "lucide-react";

/**
 * The identity vault holds sensitive data, so it stays locked behind a
 * second password prompt after login (like a password manager).
 * The data is only ever fetched from the server after this unlock.
 */
export default function VaultGate({ username, onUnlock, onLogout }: {
  username: string;
  onUnlock: () => void;
  onLogout: () => void;
}) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    setErr("");
    if (!pw) { setErr("请输入密码"); return; }
    // re-verify the password against the identity service
    const res = await fetch("/api/begin", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password: pw }),
    });
    if (res.ok) {
      setPw("");
      onUnlock();
    } else {
      const data = await res.json().catch(() => ({}));
      setErr((data as { error?: string }).error ?? "解锁失败");
    }
  }

  return (
    <form className="card col" onSubmit={submit}>
      <h1><Lock size={18} /> 身份信息库已锁定</h1>
      <p className="dim">{username} · 再次输入密码以查看敏感信息。</p>
      <input type="password" value={pw} onChange={e => setPw(e.target.value)} autoFocus placeholder="密码" />
      <button className="lc-trigger btn-primary">解锁</button>
      <button type="button" className="lc-trigger" onClick={onLogout}><LogOut size={16} /> 退出登录</button>
      {err && <p className="err">{err}</p>}
    </form>
  );
}
