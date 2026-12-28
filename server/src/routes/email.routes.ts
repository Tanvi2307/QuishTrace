import { Router } from "express";
import {
  getEmailAttachmentController,
  getEmailByIdController,
  importSampleEmailsController,
  listEmailsController,
  uploadEmailController,
} from "../controllers/email.controller";
import { verifyToken } from "../middlewares/jwt.middleware";
import { uploadRateLimiter } from "../middlewares/rateLimit.middleware";
import { emlUpload } from "../middlewares/upload.middleware";

const router = Router();

router.get("/", verifyToken, listEmailsController);
router.get("/:id", verifyToken, getEmailByIdController);
router.get("/:id/attachments/:attachmentId", verifyToken, getEmailAttachmentController);
router.post(
  "/upload",
  verifyToken,
  uploadRateLimiter,
  emlUpload.single("file"),
  uploadEmailController,
);
router.post(
  "/import-sample",
  verifyToken,
  uploadRateLimiter,
  importSampleEmailsController,
);

export default router;
