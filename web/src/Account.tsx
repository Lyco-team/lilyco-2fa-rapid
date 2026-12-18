import { useCallback, useEffect, useState } from "react";
import { Trash2, Plus, Copy, Check } from "lucide-react";
import { api } from "./api";

type App = { clientId: string; name: string; redirectUris: string[]; createdAt: number };
type Grant = { clientId: string; clientName: string; scope: string; createdAt: number };

export const ISSUER = location.origin;

function CopyField({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="copy-field">
      <span className="dim">{label}</span>
      <code>{value}</code>
      <button className="lc-trigger icon" title="复制" onClick={async () => {
        await navigator.clipboard.writeText(value).catch(() => {});
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      }}>{copied ? <Check size={14} /> : <Copy size={14} />}</button>
    </div>
  );
}

export default function Account() {
  const [apps, setApps] = useState<App[]>([]);
  const [grants, setGrants] = useState<Grant[]>([]);
  const [name, setName] = useState("");
  const [uris, setUris] = useState("");
  const [created, setCreated] = useState<{ clientId: string; clientSecret: string } | null>(null);
  const [error, setError] = useState("");

  const reload = useCallback(() => {
    api<{ apps: App[] }>("/api/clients").then(r => setApps(r.apps)).catch(e => setError(e.message));
    api<{ grants: Grant[] }>("/api/grants").then(r => setGrants(r.grants)).catch(() => {});
  }, []);
  useEffect(reload, [reload]);

  async function create(ev: React.FormEvent) {
    ev.preventDefault();
    setError("");
    setCreated(null);
    try {
      const r = await api<{ clientId: string; clientSecret: string }>("/api/clients", "POST", {
        name, redirectUris: uris.split("\n").map(s => s.trim()).filter(Boolean),
      });
      setCreated(r);
      setName("");
      setUris("");
      reload();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function removeApp(id: string) {
    if (!confirm("删除此应用？使用它的服务将无法再登录。")) return;
    await api(`/api/clients/${id}`, "DELETE");
    reload();
  }
  async function revoke(id: string) {
    if (!confirm("撤销对此应用的授权？")) return;
    await api(`/api/grants/${id}`, "DELETE");
    reload();
  }

  return (
    <div className="account">
      <section className="card col">
        <h1>接入我的应用</h1>
        <p className="dim">让其他应用用 2fa.lilyco42.top 登录：标准 OAuth 2.0 授权码流程 + PKCE + OIDC。</p>
        <div className="endpoints">
          <CopyField label="Issuer" value={ISSUER} />
          <CopyField label="发现文档" value={`${ISSUER}/oauth/.well-known/openid-configuration`} />
          <CopyField label="授权端点" value={`${ISSUER}/oauth/authorize`} />
          <CopyField label="令牌端点" value={`${ISSUER}/oauth/token`} />
          <CopyField label="用户信息" value={`${ISSUER}/oauth/userinfo`} />
          <CopyField label="公钥 (JWKS)" value={`${ISSUER}/oauth/jwks.json`} />
        </div>
      </section>

      <section className="card col">
        <h2>新建应用</h2>
        <form className="col" onSubmit={create}>
          <input value={name} onChange={e => setName(e.target.value)} placeholder="应用名称，例如：lain42 控制台" />
          <textarea rows={3} value={uris} onChange={e => setUris(e.target.value)}
            placeholder={"回调地址，每行一个\nhttps://app.example.com/auth/callback"} />
          <button className="lc-trigger btn-primary" disabled={!name || !uris.trim()}>
            <Plus size={16} /> 创建
          </button>
        </form>
        {created && (
          <div className="created">
            <p><strong>请立即保存密钥，它只显示这一次：</strong></p>
            <CopyField label="Client ID" value={created.clientId} />
            <CopyField label="Client Secret" value={created.clientSecret} />
          </div>
        )}
        {error && <p className="err">{error}</p>}
      </section>

      <section className="card col">
        <h2>我的应用</h2>
        {apps.length === 0 && <p className="dim">还没有应用。</p>}
        <ul className="plain">
          {apps.map(a => (
            <li key={a.clientId}>
              <span>
                <strong>{a.name}</strong>
                <br />
                <span className="dim mono">{a.clientId}</span>
                {a.redirectUris.map(u => <><br /><span className="dim mono" key={u}>{u}</span></>)}
              </span>
              <button className="lc-trigger icon" onClick={() => removeApp(a.clientId)} title="删除"><Trash2 size={14} /></button>
            </li>
          ))}
        </ul>
      </section>

      <section className="card col">
        <h2>已授权的应用</h2>
        {grants.length === 0 && <p className="dim">还没有应用获得授权。</p>}
        <ul className="plain">
          {grants.map(g => (
            <li key={g.clientId}>
              <span>
                <strong>{g.clientName}</strong>
                <br />
                <span className="dim">{g.scope} · {new Date(g.createdAt).toLocaleDateString()}</span>
              </span>
              <button className="lc-trigger" onClick={() => revoke(g.clientId)}>撤销</button>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
