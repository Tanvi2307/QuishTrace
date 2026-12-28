import multer from "multer";
import path from "path";

const storage = multer.memoryStorage();

function createExtensionFilter(allowedExts: string[]) {
  return (
    _req: Express.Request,
    file: Express.Multer.File,
    cb: multer.FileFilterCallback,
  ) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!allowedExts.includes(ext)) {
      const error = new Error(
        `Invalid file type. Allowed: ${allowedExts.join(", ")}`,
      ) as Error & { statusCode?: number };
      error.statusCode = 400;
      return cb(error);
    }
    return cb(null, true);
  };
}

export const emlUpload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: createExtensionFilter([".eml"]),
});

export const authLogUpload = multer({
  storage,
  limits: { fileSize: 15 * 1024 * 1024 },
  fileFilter: createExtensionFilter([".csv", ".json"]),
});
