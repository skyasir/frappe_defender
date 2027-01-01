import { io, type Socket } from 'socket.io-client'

let socket: Socket | null = null

// Frappe's realtime socket, found the way Desk finds it: same origin, or the socketio port
// when the bench runs a dev server.
export function getSocket(): Socket {
  if (socket) return socket
  const w = window as any
  let host = window.location.origin
  if (w.dev_server) {
    const parts = host.split(':')
    if (parts.length > 2) host = `${parts[0]}:${parts[1]}`
    host = `${host}:${w.socketio_port || 9000}`
  }
  socket = io(`${host}/${w.site_name}`, { withCredentials: true, reconnectionAttempts: 3 })
  return socket
}

// Resolves once connected, or after `ms` either way: a missing socket must never block the page.
export function whenConnected(ms = 1500): Promise<boolean> {
  const s = getSocket()
  if (s.connected) return Promise.resolve(true)
  return new Promise((resolve) => {
    const done = (ok: boolean) => {
      clearTimeout(timer)
      s.off('connect', onConnect)
      resolve(ok)
    }
    const onConnect = () => done(true)
    const timer = setTimeout(() => done(false), ms)
    s.on('connect', onConnect)
  })
}
