/** Real client address and port of a connection (from the socket or an incoming PROXY header). */
export interface ConnInfo {
  address: string;
  port: number;
}

const infos = new WeakMap<object, ConnInfo>();

export const setConnInfo = (socket: object, info: ConnInfo): void => {
  infos.set(socket, info);
};

export const getConnInfo = (socket: object): ConnInfo | undefined => infos.get(socket);
