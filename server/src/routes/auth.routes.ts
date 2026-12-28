import { Router } from "express";
import {
  getMeController,
  loginController,
  logoutController,
  registerController,
} from "../controllers/auth.controller";
import { verifyToken } from "../middlewares/jwt.middleware";
import { loginRateLimiter } from "../middlewares/rateLimit.middleware";

const router = Router();

router.post("/register", loginRateLimiter, registerController);
router.post("/login", loginRateLimiter, loginController);
router.get("/me", verifyToken, getMeController);
router.post("/logout", verifyToken, logoutController);

export default router;
