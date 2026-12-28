/**
 * Detection Adapter — Explicit Boundary Between PERN App and Future ML Team.
 *
 * IMPORTANT:
 * - NO ML models, QR decoders, phishing classifiers, or anomaly detectors live here.
 * - NEVER reads data/ground_truth/.
 * - Every generated placeholder result is strictly tagged with `source: "MOCK"`
 *   so the UI can transparently disclose mock vs real ML output.
 */

export interface MockQrPlaceholder {
  qrPayloads: string[];
  qrSource: "MOCK" | "NONE";
}

export interface MockUrlAssessment {
  verdict: "UNKNOWN" | "BENIGN" | "SUSPICIOUS" | "MALICIOUS";
  confidence: number | null;
  riskReasons: string[];
  source: "MOCK";
}

export function buildMockQrEvidence(
  hasImage: boolean,
  emailCode: string,
): MockQrPlaceholder {
  if (!hasImage) {
    return { qrPayloads: [], qrSource: "NONE" };
  }

  return {
    qrPayloads: [
      `MOCK_PLACEHOLDER: QR image attached in ${emailCode} — awaiting ML/Python decoder webhook.`,
    ],
    qrSource: "MOCK",
  };
}

export function buildMockUrlAssessment(rawUrl: string): MockUrlAssessment {
  // Explicitly mock placeholder — NOT a phishing classification model.
  return {
    verdict: "UNKNOWN",
    confidence: null,
    riskReasons: [
      "Placeholder mock entry: phishing URL classification model is not connected yet.",
      `URL captured safely offline without visiting: ${rawUrl}`,
    ],
    source: "MOCK",
  };
}

export function getDefaultRecommendedActions(severity: string) {
  const base = [
    {
      title: "Review email headers and QR attachment",
      detail:
        "Inspect sender address, reply-to domain, and wait for verified QR/URL decoding output from the ML service before taking irreversible action.",
      priority: "HIGH" as const,
    },
    {
      title: "Verify recent user authentication activity",
      detail:
        "Confirm with the affected user whether recent login cities, devices, and timestamps match legitimate travel or shift activity.",
      priority: "HIGH" as const,
    },
    {
      title: "Document investigation notes",
      detail:
        "Record analyst findings and update incident status once evidence review is complete.",
      priority: "LOW" as const,
    },
  ];

  if (severity === "HIGH" || severity === "CRITICAL") {
    return [
      {
        title: "Revoke active user sessions and rotate credentials",
        detail:
          "Force sign-out across active devices, reset password, and require MFA re-enrollment as a precaution.",
        priority: "HIGH" as const,
      },
      {
        title: "Block reported destination URL in proxy / DNS filter",
        detail:
          "Submit the final URL to the enterprise blocklist after verifying it is not a legitimate internal resource.",
        priority: "HIGH" as const,
      },
      ...base,
    ];
  }

  return base;
}
