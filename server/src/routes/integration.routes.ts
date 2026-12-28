import { Router } from "express";
import {
  dashboardSummaryController,
  integrationStatusController,
  submitMlAuthAnomaliesController,
  submitMlIncidentController,
  submitMlUrlResultController,
} from "../controllers/integration.controller";
import {
  verifyMlWebhookOrToken,
  verifyToken,
} from "../middlewares/jwt.middleware";
import { webhookRateLimiter } from "../middlewares/rateLimit.middleware";

const router = Router();

router.get("/dashboard/summary", verifyToken, dashboardSummaryController);
router.get("/integrations/status", verifyToken, integrationStatusController);

// ML Integration Hooks (HMAC-SHA256 x-ml-signature OR Analyst JWT)
router.post(
  "/integrations/ml/url-results",
  webhookRateLimiter,
  verifyMlWebhookOrToken,
  submitMlUrlResultController,
);
router.post(
  "/integrations/ml/auth-anomalies",
  webhookRateLimiter,
  verifyMlWebhookOrToken,
  submitMlAuthAnomaliesController,
);
router.post(
  "/integrations/ml/incidents",
  webhookRateLimiter,
  verifyMlWebhookOrToken,
  submitMlIncidentController,
);

export default router;
