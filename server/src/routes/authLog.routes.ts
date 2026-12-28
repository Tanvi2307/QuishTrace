import { Router } from "express";
import {
  importSampleAuthLogsController,
  listAuthLogsController,
  uploadAuthLogsController,
} from "../controllers/authLog.controller";
import { verifyToken } from "../middlewares/jwt.middleware";
import { uploadRateLimiter } from "../middlewares/rateLimit.middleware";
import { authLogUpload } from "../middlewares/upload.middleware";

const router = Router();

router.get("/", verifyToken, listAuthLogsController);
router.post(
  "/upload",
  verifyToken,
  uploadRateLimiter,
  authLogUpload.single("file"),
  uploadAuthLogsController,
);
router.post(
  "/import-sample",
  verifyToken,
  uploadRateLimiter,
  importSampleAuthLogsController,
);

export default router;
