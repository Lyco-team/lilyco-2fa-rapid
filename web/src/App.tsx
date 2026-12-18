import { useCallback, useEffect, useMemo, useState } from "react";
import { KeyRound, LogOut, Plus, ShieldCheck, Trash2, Fingerprint, Copy, Lock } from "lucide-react";
import {
  startRegistration,
  startAuthentication,
  browserSupportsWebAuthn,
} from "@simplewebauthn/browser";
import EntryForm, { type Entry, type Field } from "./EntryForm";
import QrCode from "./QrCode";
import VaultGate from "./VaultGate";
import Consent from "./Consent";
import Account from "./Account";
import { api } from "./api";

type Session = { username: string; passkeys: number; recoveryLeft: number; entries: number } | null;
type Step = "account" | "code" | "register";
type Passkey = { id: string; name: string; createdAt: number };

function LoginFlow({ onDone }: { onDone: () => void }) {
  const [step, setStep] = useState<Step>("account");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [otpauth, setOtpauth] = useState("");
  const [recovery, setRecovery] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const canPasskey = useMemo(() => browserSupportsWebAuthn(), []);

  async function begin(ev: React.FormEvent) {
    ev.preventDefault();
    setError("");
    setBusy(true);
    try {
      const r = await api<{ flow: string; otpauth?: string; recoveryCodes?: string[]; hasPasskey?: boolean }>(
        "/api/begin", "POST", { username: username.trim().toLowerCase(), password });
      if (r.flow === "register" && r.otpauth) {
        setOtpauth(r.otpauth);
        setRecovery(r.recoveryCodes ?? []);
        setStep("register");
      } else {
        setStep("code");
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verify(ev: React.FormEvent) {
    ev.preventDefault();
    setError("");
    setBusy(true);
    try {
      await api("/api/verify", "POST", { code });
      onDone();
    } catch (e) {
      setError((e as Error).message);
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  async function withPasskey() {
    setError("");
    try {
      const u = username.trim().toLowerCase();
      const opts = await api<Record<string, unknown> & { challenge: string }>(
        "/api/passkey/login/options", "POST", { username: u });
      const response = await startAuthentication({ optionsJSON: opts as never });
      await api("/api/passkey/login/verify", "POST", { username: u, response });
      onDone();
    } catch (e) {
      setError((e as Error).message || String(e));
    }
  }

  async function withLilyco() {
    setError("");
    try {
      const r = await api<{ url: string }>("/api/lyco/start", "POST");
      location.href = r.url;
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (step === "register") {
    return (
      <div className="card col">
        <h1>启用验证器</h1>
        <p className="dim">用验证器 App（如 1Password、Google Authenticator、Aegis）扫描二维码，或手动输入密钥。</p>
        <QrCode text={otpauth} />
        <code className="secret">{new URLSearchParams(otpauth.split("?")[1]).get("secret")}</code>
        <h2>恢复码（只显示一次）</h2>
        <p className="dim">每个恢复码只能使用一次，请离线保存。</p>
        <div className="recovery">
          {recovery.map(c => <code key={c}>{c}</code>)}
        </div>
        <button type="button" className="lc-trigger btn-primary" onClick={() => {
          setRecovery([...recovery]);
          setStep("code");
        }}>我已保存，输入验证码</button>
      </div>
    );
  }

  return (
    <form className="card col" onSubmit={step === "account" ? begin : verify}>
      <h1>{step === "account" ? "身份验证" : "两步验证"}</h1>
      {step === "account" ? (
        <>
          <p className="dim">用户名不存在时会创建新账号。</p>
          <label className="lbl">用户名
            <input value={username} onChange={e => setUsername(e.target.value)} autoFocus
              autoCapitalize="none" autoCorrect="off" spellCheck={false} placeholder="lilyco" />
          </label>
          <label className="lbl">密码
            <input type="password" value={password} onChange={e => setPassword(e.target.value)}
              autoComplete="current-password" placeholder="至少 8 位" />
          </label>
          <button className="lc-trigger btn-primary" disabled={busy}>
            {busy ? "请稍候…" : "继续"}
          </button>
          <button type="button" className="lc-trigger" onClick={withLilyco}>
            <ShieldCheck size={16} /> 使用 lilyco42.top 账号登录
          </button>
          {canPasskey && (
            <button type="button" className="lc-trigger" onClick={withPasskey} disabled={!username}>
              <Fingerprint size={16} /> 用通行密钥登录
            </button>
          )}
        </>
      ) : (
        <>
          <p className="dim">输入验证器 App 中的 6 位验证码，或一个恢复码。</p>
          <input className="code-input" value={code} onChange={e => setCode(e.target.value)} autoFocus
            inputMode="text" placeholder="123456" autoComplete="one-time-code" />
          <button className="lc-trigger btn-primary" disabled={busy || !code}>
            {busy ? "验证中…" : "验证"}
          </button>
        </>
      )}
      {error && <p className="err" role="alert">{error}</p>}
    </form>
  );
}

function VaultHome({ session, reload }: { session: NonNullable<Session>; reload: () => void }) {
  const [unlocked, setUnlocked] = useState(false);
  const [entries, setEntriesState] = useState<Entry[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState("");

  const setEntries = useCallback((updater: (prev: Entry[]) => Entry[]) => setEntriesState(updater), []);

  useEffect(() => {
    setUnlocked(false);
    setEntriesState([]);
    setSelected(null);
  }, [session.username]);

  useEffect(() => {
    if (!unlocked) return;
    api<{ entries: Entry[] }>("/api/entries").then(r => setEntriesState(r.entries)).catch(e => setError(e.message));
    api<{ passkeys: Passkey[] }>("/api/passkeys").then(r => setPasskeys(r.passkeys)).catch(() => {});
  }, [unlocked]);

  async function logout() {
    await api("/api/logout", "POST").catch(() => {});
    reload();
  }

  async function addPasskey() {
    setError("");
    try {
      const opts = await api<Record<string, unknown> & { challenge: string }>("/api/passkey/register/options", "POST");
      const response = await startRegistration({ optionsJSON: opts as never });
      await api("/api/passkey/register/verify", "POST", { response, name: navigator.userAgent.includes("Firefox") ? "Firefox" : "浏览器通行密钥" });
      const r = await api<{ passkeys: Passkey[] }>("/api/passkeys");
      setPasskeys(r.passkeys);
    } catch (e) {
      setError((e as Error).message || String(e));
    }
  }

  async function rotateRecovery() {
    if (!confirm("生成新的恢复码？旧的恢复码将全部失效。")) return;
    const r = await api<{ codes: string[] }>("/api/recovery/rotate", "POST");
    setCodes(r.codes);
  }

  async function saveEntry(e: Entry) {
    const r = e.id
      ? await api<Entry>(`/api/entries/${e.id}`, "PUT", { name: e.name, fields: e.fields, notes: e.notes })
      : await api<Entry>("/api/entries", "POST", { name: e.name, fields: e.fields, notes: e.notes });
    setEntries(prev => {
      const rest = prev.filter(x => x.id !== r.id);
      return [r, ...rest];
    });
    setSelected(r.id);
  }

  async function removeEntry(id: string) {
    if (!confirm("删除此条目？")) return;
    await api(`/api/entries/${id}`, "DELETE");
    setEntries(prev => prev.filter(x => x.id !== id));
    setSelected(null);
  }

  async function removePasskey(id: string) {
    if (!confirm("移除这个通行密钥？")) return;
    await api(`/api/passkeys/${encodeURIComponent(id)}`, "DELETE");
    setPasskeys(prev => prev.filter(p => p.id !== id));
  }

  const filtered = entries.filter(e => {
    if (!q) return true;
    const hay = [e.name, e.notes, ...e.fields.flatMap(f => [f.k, f.v])].join(" ").toLowerCase();
    return hay.includes(q.toLowerCase());
  });
  const current = entries.find(e => e.id === selected) ?? null;

  if (!unlocked) {
    return (
      <div className="center">
        <VaultGate
          username={session.username}
          onUnlock={() => setUnlocked(true)}
          onLogout={logout}
        />
      </div>
    );
  }

  return (
    <div className="vault">
      <header className="vault-top">
        <ShieldCheck size={18} />
        <strong>{session.username}</strong>
        <input className="vault-search" placeholder="搜索条目…" value={q} onChange={e => setQ(e.target.value)} />
        <button className="lc-trigger" onClick={() => { setSelected(null); }}>
          <Plus size={16} /> 新建
        </button>
        <button className="lc-trigger" onClick={() => setUnlocked(false)}><Lock size={16} /> 锁定</button>
        <button className="lc-trigger" onClick={logout}><LogOut size={16} /> 退出</button>
      </header>

      <div className="vault-body">
        <aside className="vault-list">
          {filtered.length === 0 && <p className="dim pad">还没有条目</p>}
          {filtered.map(e => (
            <button key={e.id} className={"entry" + (e.id === selected ? " active" : "")} onClick={() => setSelected(e.id)}>
              <strong>{e.name || "未命名"}</strong>
              <span className="dim">{e.fields.length} 个字段</span>
            </button>
          ))}
        </aside>
        <div className="vault-main">
        <EntryForm key={selected ?? "new"} entry={current} onSave={saveEntry} onDelete={current ? () => removeEntry(current.id) : undefined} />
        <section className="settings card col">
          <h2><Fingerprint size={16} /> 通行密钥</h2>
          {passkeys.length === 0 && <p className="dim">还没有，添加一个可在下次登录时免密码验证。</p>}
          <ul className="plain">
            {passkeys.map(p => (
              <li key={p.id}>
                <span>{p.name} <span className="dim">· {new Date(p.createdAt).toLocaleDateString()}</span></span>
                <button className="lc-trigger icon" onClick={() => removePasskey(p.id)} title="移除"><Trash2 size={14} /></button>
              </li>
            ))}
          </ul>
          <button className="lc-trigger" onClick={addPasskey} disabled={!browserSupportsWebAuthn()}>
            <Plus size={16} /> 添加通行密钥
          </button>

          <h2><KeyRound size={16} /> 恢复码</h2>
          <p className="dim">剩余 {session.recoveryLeft} 个。</p>
          <button className="lc-trigger" onClick={rotateRecovery}><Copy size={16} /> 重新生成恢复码</button>
          {codes && (
            <div className="recovery">{codes.map(c => <code key={c}>{c}</code>)}</div>
          )}
          {error && <p className="err">{error}</p>}
        </section>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [session, setSession] = useState<Session | undefined>(undefined);
  const [tab, setTab] = useState<"vault" | "account">("vault");
  const params = useMemo(() => new URLSearchParams(location.search), []);

  const reload = useCallback(() => {
    if (params.get("lyco") === "1") {
      api("/api/lyco/callback" + location.search.replace(/^\?lyco=1&?/, "?").replace(/^$/, ""))
        .then(() => api<Session>("/api/session"))
        .then(r => setSession(r && r.username ? r : null))
        .catch(() => setSession(null));
      return;
    }
    api<Session>("/api/session")
      .then(r => {
        setSession(r && r.username ? r : null);
        // after a login that was started by an app, go back to the authorization request
        const ret = params.get("return");
        if (r?.username && ret) location.href = ret;
      })
      .catch(() => setSession(null));
  }, [params]);
  useEffect(reload, [reload]);

  const consent = params.get("consent");
  const nav = session && !consent && (
    <nav className="tabs">
      <button className={"lc-trigger" + (tab === "vault" ? " tab-on" : "")} onClick={() => setTab("vault")}>个人信息库</button>
      <button className={"lc-trigger" + (tab === "account" ? " tab-on" : "")} onClick={() => setTab("account")}>账户对接</button>
    </nav>
  );

  return (
    <div className="page">
      {consent && session ? (
        <div className="center">
          <Consent authorizeUrl={consent} onCancel={() => { location.href = "/"; }} />
        </div>
      ) : session === undefined ? null : session ? (
        <>
          {nav}
          {tab === "account" ? (
            <div className="center-align"><Account /></div>
          ) : (
            <VaultHome session={session} reload={reload} />
          )}
        </>
      ) : (
        <div className="center"><LoginFlow onDone={reload} /></div>
      )}
    </div>
  );
}

export type { Field, Entry };
