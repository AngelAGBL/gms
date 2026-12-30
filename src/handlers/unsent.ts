// Bytes accepted by socket.write() that never reached the client (the connection ended first).
// Streaming code records them here so the request statistics only count bytes actually written out.
const unsent = new WeakMap<object, number>();

export function addUnsentBytes(socket: object, bytes: number): void {
  if (bytes > 0) unsent.set(socket, (unsent.get(socket) ?? 0) + bytes);
}

export function getUnsentBytes(socket: object): number {
  return unsent.get(socket) ?? 0;
}
