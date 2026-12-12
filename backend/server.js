import dotenv from "dotenv";
import cors from "cors";
import express from "express";
import http from "http";
import session from "express-session";
import { RedisStore } from "connect-redis";
import { createClient } from "redis";
import { Server as socketIO } from "socket.io";
import { fileURLToPath } from "node:url";
import path from "node:path";
import DockerOrchestrator from "./utils/dockerOrchestrator.js";
import { createUploadRouter } from "./routes/upload.js";
import { createGithubRouter } from "./routes/githubRoutes.js";
import passport from "passport";
import {
  configureProxyTrust,
  createSessionCookieOptions,
  registerSessionSocketHandlers,
  resolveGithubUrlConfig,
  validateSecurityConfig
} from "./utils/accessControl.js";
import {
  createRedisReportStore,
  createRedisScanRecordStore,
  createRedisSessionRegistry,
  validateRedisConfiguration
} from "./utils/redisPersistence.js";
import { deriveReportIntegrityKey } from "./utils/reportIntegrity.js";

export const createApplication = ({
  redisClient,
  env = process.env,
  securityConfig = validateSecurityConfig(env),
  logger = console,
  uploadRouterOptions = {},
  githubRouterOptions = {},
  reportStoreOptions = {},
  sessionRegistryOptions = {},
  scanRecordStoreOptions = {},
  orchestratorFactory = (io, options) => new DockerOrchestrator(io, options)
} = {}) => {
  if (!redisClient || typeof redisClient.eval !== "function") {
    throw new TypeError("A connected Redis client is required for application startup");
  }

  const app = express();
  const server = http.createServer(app);
  const { corsOrigins: allowedOrigins, frontendUrl: browserOrigin } =
    resolveGithubUrlConfig(env, securityConfig);
  const reportIntegrityKey = deriveReportIntegrityKey(env.SESSION_SECRET);
  app.locals.browserAllowedOrigins = [browserOrigin];
  configureProxyTrust(app, securityConfig);

  const checkOrigin = (origin, callback) => {
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error("Not allowed by CORS"));
  };
  const io = new socketIO(server, {
    cors: {
      origin: checkOrigin,
      methods: ["GET", "POST"],
      credentials: true,
    },
  });

  const sessionRegistry = createRedisSessionRegistry({
    client: redisClient,
    onDelete: (sessionId) => io.in(sessionId).socketsLeave(sessionId),
    ...sessionRegistryOptions
  });
  const scanRecordStore = createRedisScanRecordStore({
    client: redisClient,
    ...scanRecordStoreOptions
  });
  const reportStore = createRedisReportStore({
    client: redisClient,
    ...reportStoreOptions
  });
  const orchestrator = orchestratorFactory(io, {
    executionMode: securityConfig.executionMode,
    buildNetwork: securityConfig.buildNetwork
  });
  const sessionMiddleware = session({
    name: env.SESSION_COOKIE_NAME || "luminicent_session",
    secret: env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    rolling: true,
    store: new RedisStore({
      client: redisClient,
      prefix: "luminicent:web-session:",
    }),
    cookie: createSessionCookieOptions(env, securityConfig),
  });

  app.get("/", (_req, res) => {
    res.send("Luminicent backend is running.");
  });

  app.get("/api/health", (_req, res) => {
    const ready = redisClient.isReady === true;
    res.status(ready ? 200 : 503).json({
      ok: ready,
      status: ready ? "persistence-ready" : "unavailable",
      persistenceReady: ready,
      scanExecutionAvailable: false,
      timestamp: new Date().toISOString(),
    });
  });

  app.use(cors({
    origin: (origin, callback) => {
      if (!origin) return callback(null, true);
      if (allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "X-Luminicent-CSRF",
      "X-Luminicent-Session-Id",
      "X-Luminicent-Session-Token",
    ],
  }));
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.use(express.static("public"));
  app.use(passport.initialize());
  app.use(sessionMiddleware);
  io.engine.use(sessionMiddleware);

  app.use((req, _res, next) => {
    req.io = io;
    req.orchestrator = orchestrator;
    req.sessionRegistry = sessionRegistry;
    req.scanRecordStore = scanRecordStore;
    req.reportStore = reportStore;
    next();
  });

  app.use("/api", createUploadRouter({
    ...uploadRouterOptions,
    reportIntegrityKey,
    logger
  }));
  app.use("/api/github", createGithubRouter({
    ...githubRouterOptions,
    reportIntegrityKey,
    logger
  }));
  app.use("/auth/github", createGithubRouter({
    ...githubRouterOptions,
    reportIntegrityKey,
    logger
  }));

  registerSessionSocketHandlers(io, sessionRegistry, {
    allowedOrigins: [browserOrigin]
  });

  app.use((err, req, res, next) => {
    logger.error("Request failed", {
      method: req.method,
      path: req.path,
      code: err.code || err.name || "UNKNOWN",
    });
    if (res.headersSent) {
      next(err);
      return;
    }
    if (err.type === "entity.parse.failed") {
      res.status(400).json({ error: "Malformed JSON request" });
      return;
    }
    if (err.type === "entity.too.large") {
      res.status(413).json({ error: "Request body exceeds the configured limit" });
      return;
    }
    res.status(500).json({ error: "Internal server error" });
  });

  let closePromise;
  return {
    app,
    server,
    io,
    sessionMiddleware,
    sessionRegistry,
    scanRecordStore,
    reportStore,
    orchestrator,
    securityConfig,
    close() {
      if (!closePromise) {
        closePromise = (async () => {
          sessionRegistry.close();
          await new Promise((resolve) => io.close(resolve));
          await orchestrator.cleanupAll();
        })();
      }
      return closePromise;
    }
  };
};

const startBackend = async () => {
  dotenv.config();
  const securityConfig = validateSecurityConfig();
  const redisUrl = validateRedisConfiguration(process.env);
  let initializing = true;
  const redisClient = createClient({
    url: redisUrl,
    socket: {
      connectTimeout: 5000,
      reconnectStrategy(retries) {
        if (initializing && retries >= 3) {
          return new Error("Initial Redis connection attempts exhausted");
        }
        return Math.min(retries * 100, 1000);
      }
    }
  });
  redisClient.on("error", (error) => {
    console.error("Persistent Redis connection error", {
      code: error.code || error.name || "UNKNOWN"
    });
  });
  try {
    await redisClient.connect();
    await redisClient.ping();
    initializing = false;
  } catch {
    initializing = false;
    if (redisClient.isOpen) redisClient.destroy();
    throw new Error("Persistent Redis storage is unavailable; startup aborted");
  }

  let application;
  try {
    application = createApplication({ redisClient, securityConfig });
    const host = securityConfig.host;
    const port = process.env.PORT || 5000;
    await new Promise((resolve, reject) => {
      application.server.once("error", reject);
      application.server.listen(port, host, resolve);
    });
    const boundary = securityConfig.tlsProxyMode
      ? " Backend access must be through the configured trusted TLS-terminating proxy."
      : "";
    console.log(`Server listening on configured interface ${host}:${port}.${boundary}`);
    console.log("Persistent Redis session and scan storage connected.");
  } catch (error) {
    if (application) {
      await application.close().catch(() => {});
    }
    if (redisClient.isOpen) await redisClient.quit();
    throw error;
  }

  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; closing the server and cleaning Docker sessions.`);
    try {
      await application.close();
    } catch (error) {
      console.error("Docker session cleanup during shutdown failed", {
        code: error.code || error.name || "UNKNOWN"
      });
      process.exitCode = 1;
    } finally {
      if (redisClient.isOpen) {
        try {
          await redisClient.quit();
        } catch (error) {
          console.error("Persistent Redis shutdown failed", {
            code: error.code || error.name || "UNKNOWN"
          });
          process.exitCode = 1;
        }
      }
    }
  };
  process.once("SIGINT", () => { void shutdown("SIGINT"); });
  process.once("SIGTERM", () => { void shutdown("SIGTERM"); });
  return application;
};

if (process.argv[1] &&
    fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  startBackend().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
