const DESCRIPTIONS: Record<string, string> = {
  openid: "确认你的身份",
  profile: "读取你的用户名",
  email: "读取你的邮箱地址",
};

export function formatScope(s: string): string {
  return DESCRIPTIONS[s] ?? s;
}
