import type { NextFunction, Request, Response } from "express";
import type { AuthRequest } from "../schemas/auth.schema";
import { loginSchema, registerSchema } from "../validators/auth.validator";
import {
  getAnalystProfile,
  loginAnalyst,
  logoutAnalyst,
  registerAnalyst,
} from "../services/auth.service";

export async function registerController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const validated = registerSchema.parse(req.body);
    const user = await registerAnalyst(validated);

    return res.status(201).json({
      success: true,
      message: "Analyst account created successfully",
      data: user,
    });
  } catch (error) {
    return next(error);
  }
}

export async function loginController(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const validated = loginSchema.parse(req.body);
    const user = await loginAnalyst(validated);

    return res.status(200).json({
      success: true,
      message: "Signed in successfully",
      data: user,
    });
  } catch (error) {
    return next(error);
  }
}

export async function getMeController(
  req: AuthRequest,
  res: Response,
  next: NextFunction,
) {
  try {
    const user = await getAnalystProfile(req.user?.userId);

    return res.status(200).json({
      success: true,
      data: user,
    });
  } catch (error) {
    return next(error);
  }
}

export async function logoutController(
  req: AuthRequest,
  res: Response,
  next: NextFunction,
) {
  try {
    await logoutAnalyst(req.user?.userId);

    return res.status(200).json({
      success: true,
      message: "Signed out successfully",
    });
  } catch (error) {
    return next(error);
  }
}
