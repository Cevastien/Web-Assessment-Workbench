// Names: OWASP Top 10:2025, https://top10.owasp.org/2025/ (CC BY 3.0).
export const owasp2025 = [
  ["A01","Broken Access Control"],["A02","Security Misconfiguration"],["A03","Software Supply Chain Failures"],
  ["A04","Cryptographic Failures"],["A05","Injection"],["A06","Insecure Design"],["A07","Authentication Failures"],
  ["A08","Software or Data Integrity Failures"],["A09","Security Logging and Alerting Failures"],["A10","Mishandling of Exceptional Conditions"],
] as const;
export function suggestedOwasp(title:string):string|null {
  const name=title.toLowerCase();
  if(/sql injection|cross.site scripting|\bxss\b|command injection/.test(name))return "A05";
  if(/csrf|idor|access control|path traversal|cross.domain|\bcors\b/.test(name))return "A01";
  if(/content security policy|clickjack|security header|x.content.type|misconfig|cache.control/.test(name))return "A02";
  if(/outdated|vulnerable.*(library|dependency)|supply chain/.test(name))return "A03";
  if(/\btls\b|\bssl\b|weak cipher|cryptograph/.test(name))return "A04";
  if(/session fixation|authentication|password policy/.test(name))return "A07";
  if(/subresource integrity|integrity hash/.test(name))return "A08";
  if(/logging|audit log/.test(name))return "A09";
  if(/stack trace|exception|error handling/.test(name))return "A10";
  return null;
}
