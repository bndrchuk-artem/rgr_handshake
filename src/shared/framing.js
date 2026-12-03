'use strict';

const MAX_FRAME_BYTES = 10 * 1024 * 1024; // 10 MB

/**
 * Encodes a JSON-serializable object into a length-prefixed TCP frame
 * (4-byte big-endian unsigned integer length header + UTF-8 JSON payload).
 * @param {object} messageObj
 * @returns {Buffer}
 */
function encodeFrame(messageObj) {
  const payload = Buffer.from(JSON.stringify(messageObj), 'utf8');
  if (payload.length > MAX_FRAME_BYTES) {
    throw new Error(`Frame payload exceeds limit (${payload.length} > ${MAX_FRAME_BYTES} bytes)`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

/**
 * Sends a length-prefixed JSON frame over a TCP socket.
 * @param {import('node:net').Socket} socket
 * @param {object} messageObj
 * @returns {boolean}
 */
function sendFrame(socket, messageObj) {
  if (!socket || socket.destroyed || !socket.writable) {
    return false;
  }
  const frame = encodeFrame(messageObj);
  return socket.write(frame);
}

/**
 * Attaches a stateful length-prefixed JSON frame parser to a TCP socket.
 * Handles partial chunks and multiple frames arriving in a single TCP data event.
 * @param {import('node:net').Socket} socket
 * @param {(message: object) => void | Promise<void>} onMessage
 * @param {(err: Error) => void} [onError]
 * @returns {() => void} Cleanup function to remove the data listener.
 */
function attachFrameParser(socket, onMessage, onError) {
  let buffer = Buffer.alloc(0);

  const handleError = (err) => {
    if (typeof onError === 'function') {
      onError(err);
    }
  };

  const onData = (chunk) => {
    buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);

    while (buffer.length >= 4) {
      const frameLength = buffer.readUInt32BE(0);

      if (frameLength === 0 || frameLength > MAX_FRAME_BYTES) {
        buffer = Buffer.alloc(0);
        handleError(new Error(`Invalid TCP frame length: ${frameLength} bytes`));
        return;
      }

      if (buffer.length < 4 + frameLength) {
        break;
      }

      const payloadBuf = buffer.subarray(4, 4 + frameLength);
      buffer = buffer.subarray(4 + frameLength);

      let parsed;
      try {
        parsed = JSON.parse(payloadBuf.toString('utf8'));
      } catch (err) {
        handleError(new Error(`Failed to parse JSON frame: ${err.message}`));
        return;
      }

      try {
        const maybePromise = onMessage(parsed);
        if (maybePromise && typeof maybePromise.catch === 'function') {
          maybePromise.catch(handleError);
        }
      } catch (err) {
        handleError(err);
        return;
      }
    }
  };

  socket.on('data', onData);
  return () => {
    socket.off('data', onData);
  };
}

module.exports = {
  MAX_FRAME_BYTES,
  encodeFrame,
  sendFrame,
  attachFrameParser,
};
