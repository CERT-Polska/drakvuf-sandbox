// VNC of vm-N is served by QEMU as a plain Websocket on port 6400 + N
// (see `vnclisten` in cfg.template).
export const VNC_BASE_PORT = 6400;

/**
 * Returns the Websocket URL used by Live interaction for the given VM.
 *
 * Over plain HTTP the browser connects directly to QEMU's Websocket port.
 * Browsers don't allow ws:// connections from https:// pages, so when the
 * dashboard is served over HTTPS we connect to wss://<host>/vnc/<vmId> on
 * the same origin. The reverse proxy that terminates TLS should forward that
 * path to ws://<drakrun host>:<6400 + vmId>/.
 *
 * @param {number} vmId
 * @param {string} baseUrl URL of the dashboard (or of VITE_API_SERVER in dev mode)
 */
export function getVncWebsocketUrl(vmId, baseUrl) {
    const base = new URL(baseUrl);
    if (base.protocol === "https:") {
        return `wss://${base.host}/vnc/${vmId}`;
    }
    return `ws://${base.hostname}:${VNC_BASE_PORT + vmId}`;
}
