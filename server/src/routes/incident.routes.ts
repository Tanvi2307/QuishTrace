import { Router } from "express";
import {
  createIncidentController,
  generateMockIncidentController,
  generateReportController,
  getIncidentByIdController,
  getIncidentTimelineController,
  listIncidentsController,
  toggleActionController,
  updateIncidentController,
} from "../controllers/incident.controller";
import { verifyToken } from "../middlewares/jwt.middleware";

const router = Router();

router.get("/", verifyToken, listIncidentsController);
router.post("/", verifyToken, createIncidentController);
router.post("/generate-mock", verifyToken, generateMockIncidentController);
router.get("/:id", verifyToken, getIncidentByIdController);
router.get("/:id/timeline", verifyToken, getIncidentTimelineController);
router.patch("/:id", verifyToken, updateIncidentController);
router.patch("/:id/actions/:actionId", verifyToken, toggleActionController);
router.post("/:id/report", verifyToken, generateReportController);

export default router;
