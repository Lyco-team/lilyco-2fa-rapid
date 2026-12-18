import { useEffect, useState } from "react";
import { Plus, Trash2, Save, Eye, EyeOff } from "lucide-react";

export type Field = { k: string; v: string; hidden?: boolean };
export type Entry = { id: string; name: string; fields: Field[]; notes: string; updatedAt: number };

export default function EntryForm({ entry, onSave, onDelete }: {
  entry: Entry | null;
  onSave: (e: Entry) => Promise<void>;
  onDelete?: () => void;
}) {
  const [name, setName] = useState(entry?.name ?? "");
  const [notes, setNotes] = useState(entry?.notes ?? "");
  const [fields, setFields] = useState<Field[]>(entry?.fields.length ? entry.fields : [{ k: "", v: "" }]);
  const [reveal, setReveal] = useState<Record<number, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  useEffect(() => { setMsg(""); }, [entry?.id]);

  function patch(i: number, p: Partial<Field>) {
    setFields(fs => fs.map((f, j) => (j === i ? { ...f, ...p } : f)));
  }

  async function save() {
    setBusy(true);
    setMsg("");
    try {
      await onSave({ id: entry?.id ?? "", name, fields: fields.filter(f => f.k || f.v), notes, updatedAt: Date.now() });
      setMsg("已保存");
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="entry-form col">
      <input className="entry-name" value={name} onChange={e => setName(e.target.value)} placeholder="条目名称，例如：GitHub" />
      <div className="col tight">
        {fields.map((f, i) => (
          <div className="field-row" key={i}>
            <input className="f-k" placeholder="名称，如：账号" value={f.k} onChange={e => patch(i, { k: e.target.value })} />
            <input className="f-v" type={f.hidden && !reveal[i] ? "password" : "text"} placeholder="值" value={f.v}
              onChange={e => patch(i, { v: e.target.value })} />
            <button className="lc-trigger icon" title={f.hidden ? "标记为敏感" : "标记为普通"}
              onClick={() => patch(i, { hidden: !f.hidden })}>
              {f.hidden ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
            <button className="lc-trigger icon" title="删除字段" onClick={() => setFields(fs => fs.filter((_, j) => j !== i))}>
              <Trash2 size={14} />
            </button>
          </div>
        ))}
        <button className="lc-trigger add-field" onClick={() => setFields(fs => [...fs, { k: "", v: "" }])}>
          <Plus size={16} /> 添加字段
        </button>
      </div>
      <textarea rows={4} value={notes} onChange={e => setNotes(e.target.value)} placeholder="备注…" />
      <div className="row">
        <button className="lc-trigger btn-primary" onClick={save} disabled={busy || !name}>
          <Save size={16} /> {busy ? "保存中…" : entry ? "保存修改" : "创建条目"}
        </button>
        {onDelete && <button className="lc-trigger" onClick={onDelete}><Trash2 size={16} /> 删除</button>}
        {msg && <span className="dim">{msg}</span>}
      </div>
    </div>
  );
}
