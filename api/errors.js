export class ApiError extends Error {
  constructor(status, message, code) { super(message); this.status = status; if (code) this.code = code; }
}
export function requireValue(condition, message, status = 400, code) {
  if (!condition) throw new ApiError(status, message, code);
}
