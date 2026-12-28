import "dotenv/config";
import bcrypt from "bcrypt";
import { prisma } from "../src/config/db";

async function seed() {
  const adminEmail = (
    process.env.ADMIN_EMAIL || "analyst@quishtrace.local"
  ).toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD || "Analyst@12345";
  const hashedPassword = await bcrypt.hash(adminPassword, 12);

  await prisma.analystUser.upsert({
    where: { username: "analyst" },
    update: {
      email: adminEmail,
      password: hashedPassword,
      role: "ADMIN",
    },
    create: {
      fullname: "FZ-1 Lead Analyst",
      username: "analyst",
      email: adminEmail,
      password: hashedPassword,
      role: "ADMIN",
    },
  });

  console.log("Seed completed successfully:");
  console.log(`- Analyst admin account ready (${adminEmail})`);
  console.log(
    "- Use POST /api/emails/import-sample and POST /api/auth-logs/import-sample to ingest synthetic sample data.",
  );
}

seed()
  .catch((error) => {
    console.error("Seed failed:", error);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
