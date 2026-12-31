const MAX_SCORE = 100;
const SCORE_MULTIPLIER = 10;

export function calculateRisk(signals = []) {
  const unique = new Map();

  for (const signal of signals) {
    if (
      !signal ||
      typeof signal.code !== "string" ||
      !Number.isFinite(signal.weight)
    ) {
      continue;
    }

    // Count each detection category only once.
    if (!unique.has(signal.code)) {
      unique.set(signal.code, {
        code: signal.code,
        weight: Math.max(0, signal.weight),
        reason: String(signal.reason || "Risk indicator detected.")
      });
    }
  }

  const evidence = [...unique.values()];
  const rawScore = evidence.reduce((sum, item) => sum + item.weight, 0);
  const score = Math.min(MAX_SCORE, rawScore * SCORE_MULTIPLIER);

  let level = "low";

  if (score >= 70) {
    level = "critical";
  } else if (score >= 40) {
    level = "high";
  } else if (score >= 20) {
    level = "caution";
  }

  return {
    score,
    level,
    risky: score >= 20,
    signals: evidence,
    reasons: evidence.map(item => item.reason)
  };
}
