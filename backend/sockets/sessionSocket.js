const { DeleteObjectCommand } = require("@aws-sdk/client-s3");
const { redis, ALL_SESSIONS_KEY } = require("../config/redis");
const { getStorageClientAndBucket } = require("../config/storage");

function registerSessionHandlers(io, socket) {
  socket.on("join_session", async ({ sessionId: rawSessionId, token, deviceInfo, persistentDeviceId }) => {
    const sessionId = (rawSessionId && rawSessionId !== process.env.ADMIN_SESSION_ID) ? rawSessionId.toUpperCase() : rawSessionId;
    const isAdminSession = sessionId === process.env.ADMIN_SESSION_ID;

    // Security validation: Require token for joining the admin session WebSocket
    if (isAdminSession) {
      try {
        let isValid = false;
        if (token) {
          const storedToken = await redis.get(`session:${sessionId}:token`);
          if (storedToken && storedToken === token) {
            isValid = true;
          } else {
            isValid = await redis.exists(`session:${sessionId}:token:${token}`);
          }
        }
        if (!isValid) {
          socket.emit("unauthorized", { message: "Invalid session token. Passcode required." });
          socket.disconnect();
          return;
        }
      } catch (err) {
        console.error("Redis token check failed on join_session:", err);
        socket.disconnect();
        return;
      }
    }

    socket.join(sessionId);
    socket.sessionId = sessionId;
    socket.token = token;
    socket.persistentDeviceId = persistentDeviceId;
    socket.deviceInfo = deviceInfo || { name: "Unknown Device", platform: "unknown", browser: "unknown" };
    socket.permissions = { allowText: true, allowFiles: true, allowUploads: true };

    // Fetch and cache permissions for guest tokens
    if (isAdminSession && token) {
      try {
        const val = await redis.get(`session:${sessionId}:token:${token}`);
        if (val) {
          const parsed = JSON.parse(val);
          if (parsed.permissions) {
            socket.permissions = parsed.permissions;
          }
        }
      } catch (e) {}
    }

    // Refresh overall session expiry on join
    try {
      const activeExpiry = isAdminSession ? 86400 * 365 : 86400;      // 1 year or 24 hours
      const metadataExpiry = isAdminSession ? 86400 * 365 : 86400 * 2; // 1 year or 48 hours

      await Promise.all([
        redis.expire(`session:${sessionId}:active`, activeExpiry),
        redis.expire(`session:${sessionId}:text`, metadataExpiry),
        redis.expire(`session:${sessionId}:files`, metadataExpiry),
        redis.set(`session:${sessionId}:last_active`, Date.now().toString()),
        redis.sadd(ALL_SESSIONS_KEY, sessionId)
      ]);
    } catch (e) {
      console.warn("Could not refresh session expiry in Redis:", e.message);
    }

    // Broadcast updated device list to all in room
    const sockets = await io.in(sessionId).fetchSockets();
    const uniqueDevicesMap = new Map();
    
    sockets.forEach(s => {
      const devId = s.persistentDeviceId || s.id;
      if (!uniqueDevicesMap.has(devId)) {
        uniqueDevicesMap.set(devId, {
          id: s.id,
          info: s.deviceInfo
        });
      }
    });

    const devices = Array.from(uniqueDevicesMap.values());
    io.to(sessionId).emit("room_devices", devices);
    io.to(sessionId).emit("room_size", devices.length);
  });

  socket.on("update_text", async ({ sessionId: rawSessionId, content }) => {
    const sessionId = (rawSessionId && rawSessionId !== process.env.ADMIN_SESSION_ID) ? rawSessionId.toUpperCase() : rawSessionId;
    const isAdminSession = sessionId === process.env.ADMIN_SESSION_ID;

    if (isAdminSession && socket.permissions) {
      if (socket.permissions.allowText === false || socket.permissions.allowUploads === false) {
        return socket.emit("permission_error", { message: "Text editing is disabled for this guest passcode." });
      }
    }

    const normalized = content.replace(/\r\n/g, "\n");

    const textKey = `session:${sessionId}:text`;
    const activeKey = `session:${sessionId}:active`;
    const lastActiveKey = `session:${sessionId}:last_active`;
    
    const activeExpiry = isAdminSession ? 86400 * 365 : 86400;      // 1 year or 24 hours
    const metadataExpiry = isAdminSession ? 86400 * 365 : 86400 * 2; // 1 year or 48 hours

    await redis.pipeline()
      .set(textKey, normalized, "EX", metadataExpiry)
      .expire(activeKey, activeExpiry)
      .set(lastActiveKey, Date.now().toString())
      .sadd(ALL_SESSIONS_KEY, sessionId)
      .exec();

    // Broadcast to other clients
    socket.to(sessionId).emit("text_updated", { content: normalized });
  });

  socket.on("delete_file", async ({ sessionId: rawSessionId, file }) => {
    if (!file || !file.id || !file.s3Key || typeof file.s3Key !== "string") {
      return;
    }

    const sessionId = (rawSessionId && rawSessionId !== process.env.ADMIN_SESSION_ID) ? rawSessionId.toUpperCase() : rawSessionId;
    const isAdminSession = sessionId === process.env.ADMIN_SESSION_ID;

    // Prevent path traversal or mismatched session S3 keys
    if (file.s3Key.includes("..") || !file.s3Key.startsWith(`${sessionId}/`)) {
      console.warn(`[SECURITY] Rejected delete_file: s3Key '${file.s3Key}' does not match session '${sessionId}'`);
      return socket.emit("error", { message: "Invalid file storage reference." });
    }

    if (isAdminSession && socket.permissions) {
      if (socket.permissions.allowFiles === false || socket.permissions.allowUploads === false) {
        return socket.emit("permission_error", { message: "File operations are disabled for this guest passcode." });
      }
    }

    try {
      const filesKey = `session:${sessionId}:files`;
      const filesRaw = await redis.lrange(filesKey, 0, -1);
      
      let verifiedFileStr = null;
      let verifiedFile = null;
      for (const f of filesRaw) {
        try {
          const parsed = JSON.parse(f);
          if (parsed.id === file.id && parsed.s3Key === file.s3Key) {
            verifiedFileStr = f;
            verifiedFile = parsed;
            break;
          }
        } catch (e) {}
      }

      if (!verifiedFile) {
        console.warn(`[SECURITY] File ${file.id} not found in session ${sessionId} Redis record`);
        return socket.emit("error", { message: "File not found in this session." });
      }

      const { client, bucket } = getStorageClientAndBucket(sessionId);
      await client.send(new DeleteObjectCommand({
        Bucket: bucket,
        Key: verifiedFile.s3Key
      }));

      await redis.lrem(filesKey, 1, verifiedFileStr);
      await redis.set(`session:${sessionId}:last_active`, Date.now().toString());
      io.to(sessionId).emit("file_deleted", verifiedFile.id);
    } catch (err) {
      console.error("Delete error:", err);
    }
  });

  socket.on("disconnect", async () => {
    if (socket.sessionId) {
      const sockets = await io.in(socket.sessionId).fetchSockets();
      const uniqueDevicesMap = new Map();
      
      sockets.forEach(s => {
        const devId = s.persistentDeviceId || s.id;
        if (!uniqueDevicesMap.has(devId)) {
          uniqueDevicesMap.set(devId, {
            id: s.id,
            info: s.deviceInfo
          });
        }
      });

      const devices = Array.from(uniqueDevicesMap.values());
      io.to(socket.sessionId).emit("room_devices", devices);
      io.to(socket.sessionId).emit("room_size", devices.length);
    }
  });
}

module.exports = registerSessionHandlers;
