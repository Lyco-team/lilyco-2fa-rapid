import { formatScope } from "./scope";

/**
 * OAuth consent screen, shown when an app asks to log in with this service.
 * Approving redirects back to /oauth/authorize with consent=1.
 */
export default function Consent({ authorizeUrl, onCancel }: { authorizeUrl: string; onCancel: () => void }) {
  const u = new URL(authorizeUrl, location.origin);
  const clientId = u.searchParams.get("client_id") ?? "";
  const scopes = (u.searchParams.get("scope") ?? "openid").split(/\s+/).filter(Boolean);
  const name = u.searchParams.get("client_name") || clientId;

  return (
    <div className="card col">
      <h1>授权登录</h1>
      <p>
        <strong>{name}</strong> 请求使用 2fa.lilyco42.top 登录你的账号。
      </p>
      <ul className="scopes">
        {scopes.map(s => <li key={s}>{formatScope(s)}</li>)}
      </ul>
      <p className="dim">同意后，该应用会获得一个访问令牌，可读取上面列出的信息。你可以随时在「账户对接」里撤销。</p>
      <div className="row">
        <a className="lc-trigger btn-primary" href={authorizeUrl + "&consent=1"}>同意并继续</a>
        <button className="lc-trigger" onClick={onCancel}>取消</button>
      </div>
    </div>
  );
}
