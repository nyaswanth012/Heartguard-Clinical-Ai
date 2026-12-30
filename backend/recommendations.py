"""Clinical guidance, diet recommendations, and safe contextual assistant."""

from __future__ import annotations

from typing import Any

MEDICAL_DISCLAIMER = (
    "This assessment is an educational risk-estimation tool powered by a statistical "
    "machine learning ensemble. It does NOT constitute medical advice, diagnosis, or "
    "treatment. Always consult a qualified healthcare professional for clinical decisions."
)


def get_precautions(risk_level: str) -> dict[str, Any]:
    plans = {
        "LOW_RISK": {
            "title": "Low Estimated Risk — Maintain Preventive Habits",
            "items": [
                "Maintain regular moderate aerobic exercise (150+ min/week).",
                "Keep blood pressure, cholesterol, and fasting glucose checked annually.",
                "Maintain a healthy waist circumference and body composition.",
                "Avoid tobacco use and limit alcohol intake.",
                "Aim for 7-9 hours of consistent restorative sleep nightly.",
                "Practice stress reduction (breathing exercises, walking, mindfulness).",
            ],
        },
        "MODERATE_RISK": {
            "title": "Moderate Estimated Risk — Preventive Follow-Up Advised",
            "items": [
                "Schedule a routine preventive visit with a primary care doctor or cardiologist.",
                "Monitor resting blood pressure regularly and keep a log.",
                "Check lipid panel and HbA1c every 3-6 months as advised.",
                "Build up to 30-45 minutes of daily physician-cleared physical activity.",
                "Reduce sodium intake toward < 2,000 mg/day and eliminate trans fats.",
                "Follow prescribed medications consistently and do not adjust doses on your own.",
                "Track any unusual fatigue, breathlessness, or chest discomfort.",
            ],
        },
        "HIGH_RISK": {
            "title": "Elevated Estimated Risk — Prompt Medical Evaluation Recommended",
            "items": [
                "Consult a cardiologist or physician promptly for formal diagnostic testing (ECG, echo, or stress test).",
                "Monitor blood pressure daily and share trends with your clinician.",
                "Keep sodium intake low (< 1,500 mg/day) unless otherwise advised by your doctor.",
                "Perform exercise only under your physician's guidance until cleared.",
                "Seek emergency medical care immediately for chest pain, pressure, fainting, or sudden shortness of breath.",
                "Maintain a medication and symptom log for specialist appointments.",
            ],
        },
    }
    return plans.get(risk_level, plans["MODERATE_RISK"])


def get_diet_plan(risk_level: str) -> dict[str, Any]:
    plans = {
        "LOW_RISK": {
            "title": "Balanced Heart-Healthy Diet",
            "foods_to_eat": [
                "Fatty fish (salmon, mackerel, sardines) 2x weekly",
                "Whole grains (oats, brown rice, quinoa, whole wheat)",
                "Fresh fruits and berries (2-3 servings/day)",
                "Colorful vegetables and leafy greens (3-4 servings/day)",
                "Unsalted nuts, seeds, and legumes",
                "Extra virgin olive oil as primary cooking fat",
                "Lean poultry and low-fat fermented dairy",
            ],
            "foods_to_avoid": [
                "Frequent red or processed meats",
                "Ultra-processed snacks high in sodium",
                "Sugar-sweetened beverages and refined desserts",
                "Deep-fried foods and trans fats",
                "Excessive alcohol",
            ],
        },
        "MODERATE_RISK": {
            "title": "DASH / Mediterranean Preventive Diet",
            "foods_to_eat": [
                "Leafy greens (spinach, kale, arugula) daily",
                "Oily fish 2-3x weekly for omega-3 fatty acids",
                "Beans, lentils, and chickpeas daily",
                "Oats, barley, and intact whole grains at meals",
                "Berries, citrus, and high-fiber vegetables (4+ servings/day)",
                "Unsalted walnuts, almonds, flaxseed, and chia seed",
                "Extra virgin olive oil, garlic, herbs, and spices instead of salt",
            ],
            "foods_to_avoid": [
                "Processed meats (bacon, sausage, deli meats)",
                "Refined grains and sugary drinks",
                "High-sodium canned soups and instant foods",
                "Saturated fats (butter, ghee in excess, fatty cuts)",
                "Fast food, pastries, and commercial fried foods",
                "Heavy alcohol consumption",
            ],
        },
        "HIGH_RISK": {
            "title": "Clinician-Supervised Low-Sodium Therapeutic Diet",
            "foods_to_eat": [
                "High-fiber vegetables (5+ servings/day) prepared with minimal oil",
                "Legumes, oats, and barley for soluble fiber cholesterol support",
                "Skinless lean proteins and omega-3-rich fish as approved",
                "Berries and potassium-balanced whole fruits (confirm if on kidney/ACE meds)",
                "Fresh herbs, lemon, garlic, and ginger for sodium-free flavor",
                "Adequate water intake unless fluid-restricted by a physician",
            ],
            "foods_to_avoid": [
                "All processed, cured, and high-sodium packaged foods",
                "Red meat and full-fat dairy products",
                "Trans fats, butter, cream, and deep-fried foods",
                "Added sugars, sweets, and sugary beverages",
                "Alcohol and excessive caffeine (confirm with cardiologist)",
                "Ask your doctor for a referral to a registered dietitian for a personalized plan",
            ],
        },
    }
    return plans.get(risk_level, plans["MODERATE_RISK"])


def generate_assistant_reply(message: str, latest_summary: dict[str, Any] | None = None) -> str:
    """Safe, deterministic, non-diagnostic assistant grounded in the user's latest record."""
    msg = message.lower()

    if any(k in msg for k in ("chest pain", "can't breathe", "shortness of breath", "emergency", "faint", "heart attack")):
        return (
            "If you or someone nearby is experiencing severe chest pain, pressure, radiating arm/jaw pain, "
            "sudden shortness of breath, cold sweats, or fainting, call emergency services immediately. "
            "Do not wait for an app or online check to evaluate acute symptoms."
        )

    if any(k in msg for k in ("result", "score", "latest", "assessment", "my risk", "explain")):
        if latest_summary:
            level = latest_summary["risk_level"].replace("_", " ").title()
            pct = latest_summary["risk_percentage"]
            votes = latest_summary["disease_votes"]
            total = latest_summary["total_models"]
            bp = latest_summary.get("resting_blood_pressure")
            chol = latest_summary.get("cholesterol")
            hr = latest_summary.get("max_heart_rate")
            return (
                f"Your latest saved assessment shows {pct:.1f}% estimated risk ({level}), "
                f"with {votes} of {total} ensemble models voting positive. "
                f"Recorded vitals: BP {bp} mmHg, Cholesterol {chol} mg/dL, Max HR {hr} bpm. "
                "Remember this is a statistical estimate, not a medical diagnosis—discuss any "
                "elevated result or new symptom with your physician."
            )
        return (
            "You do not have a saved assessment yet. Complete a new HeartGuard checkup first, "
            "and I can help explain how your recorded metrics and ensemble vote count work."
        )

    if any(k in msg for k in ("diet", "food", "eat", "nutrition", "salt", "sodium", "cholesterol")):
        if latest_summary:
            plan = get_diet_plan(latest_summary["risk_level"])
            top_eat = "; ".join(plan["foods_to_eat"][:4])
            top_avoid = "; ".join(plan["foods_to_avoid"][:3])
            return (
                f"Based on your latest risk tier ({plan['title']}), emphasize: {top_eat}. "
                f"Limit or avoid: {top_avoid}. Consult a dietitian before drastic changes, "
                "especially if you take blood pressure or anticoagulant medications."
            )
        return (
            "Heart-healthy eating generally follows Mediterranean or DASH patterns: leafy greens, "
            "legumes, oats, berries, unsalted nuts, olive oil, and fatty fish 2x weekly, while "
            "limiting sodium, trans fats, ultra-processed foods, and added sugars."
        )

    if any(k in msg for k in ("exercise", "workout", "walk", "run", "activity")):
        return (
            "Most adults benefit from at least 150 minutes of moderate aerobic activity per week "
            "(like brisk walking or cycling) plus 2 strength sessions. If your estimated risk is "
            "high, or if you have dizziness, chest discomfort, or uncontrolled blood pressure, "
            "get clearance from your doctor before starting or intensifying exercise."
        )

    if any(k in msg for k in ("blood pressure", "bp", "hypertension")):
        return (
            "General adult reference ranges place normal resting blood pressure below 120/80 mmHg. "
            "Reducing sodium, staying active, maintaining healthy weight, limiting alcohol, and "
            "consistent home monitoring all help. Persistent readings at or above 130/80 mmHg "
            "should be reviewed with your clinician."
        )

    if any(k in msg for k in ("medication", "medicine", "statin", "beta blocker", "aspirin", "pill")):
        return (
            "Common cardiac medications include statins (cholesterol), ACE inhibitors/ARBs and "
            "calcium-channel blockers (blood pressure), beta blockers (heart rate/workload), and "
            "antiplatelets (clot prevention). Never start, stop, or adjust any prescription "
            "medication without consulting your prescribing doctor."
        )

    if any(k in msg for k in ("security", "privacy", "encrypt", "data")):
        return (
            "Your clinical values are encrypted at rest with a per-user HKDF-derived Fernet key "
            "(AES-128-CBC + HMAC-SHA256) and bound to your account with an integrity MAC. "
            "Sessions are opaque server-side tokens with strict CSRF protection, and every "
            "security event is recorded in a tamper-evident hash-chained audit log."
        )

    if any(k in msg for k in ("hello", "hi", "hey")):
        return (
            "Hello! I am the HeartGuard Assistant. Ask me to explain your latest assessment, "
            "heart-healthy nutrition, blood pressure basics, safe exercise, or how your data is protected."
        )

    return (
        "I can help explain your latest saved assessment, heart-healthy diet and exercise habits, "
        "blood pressure basics, warning signs, and how HeartGuard protects your data. "
        "What would you like to review? (For emergencies, call local emergency services immediately.)"
    )
