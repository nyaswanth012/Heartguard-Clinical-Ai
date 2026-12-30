"""Strict Pydantic v2 request/response schemas with clinical bounds and zero extra fields."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ==================== AUTH ====================

class RegisterRequest(StrictModel):
    username: str = Field(min_length=3, max_length=32)
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        if not USERNAME_RE.match(v):
            raise ValueError(
                "Username must be 3-32 characters, starting with a letter/number, "
                "using only letters, digits, '.', '_', or '-'."
            )
        return v.lower()

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        lower = v.lower()
        if not EMAIL_RE.match(lower):
            raise ValueError("Please provide a valid email address.")
        return lower


class LoginRequest(StrictModel):
    identifier: str = Field(min_length=3, max_length=254, description="Username or email")
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)


class UserPublic(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: Literal["user", "admin"]
    is_active: bool
    last_login_at: datetime | None = None
    created_at: datetime


class SessionPublic(BaseModel):
    id: int
    ip_address: str
    user_agent: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    is_current: bool = False


# ==================== ASSESSMENTS ====================

class ClinicalInput(StrictModel):
    """Clinically bounded feature vector matching the UCI Heart Disease schema.

    Encoding notes (matches data/heart.csv):
    - sex: 0 = Female, 1 = Male
    - chest_pain_type (cp): 0 = Typical Angina, 1 = Atypical, 2 = Non-anginal, 3 = Asymptomatic
    - fasting_blood_sugar (fbs): 0 = <= 120 mg/dl, 1 = > 120 mg/dl
    - resting_ecg (restecg): 0 = Normal, 1 = ST-T wave abnormality, 2 = LV hypertrophy
    - exercise_induced_angina (exang): 0 = No, 1 = Yes
    - st_slope (slope): 0 = Upsloping, 1 = Flat, 2 = Downsloping
    - major_vessels (ca): 0..3
    - thalassemia (thal): 1 = Normal, 2 = Fixed Defect, 3 = Reversible Defect
    """

    age: int = Field(ge=18, le=120)
    sex: int = Field(ge=0, le=1)
    chest_pain_type: int = Field(ge=0, le=3)
    resting_blood_pressure: int = Field(ge=60, le=260)
    cholesterol: int = Field(ge=80, le=650)
    fasting_blood_sugar: int = Field(ge=0, le=1)
    resting_ecg: int = Field(ge=0, le=2)
    max_heart_rate: int = Field(ge=40, le=230)
    exercise_induced_angina: int = Field(ge=0, le=1)
    st_depression: float = Field(ge=0.0, le=10.0, allow_inf_nan=False)
    st_slope: int = Field(ge=0, le=2)
    major_vessels: int = Field(ge=0, le=3)
    thalassemia: int = Field(ge=1, le=3)

    def to_feature_vector(self) -> list[float]:
        return [
            float(self.age),
            float(self.sex),
            float(self.chest_pain_type),
            float(self.resting_blood_pressure),
            float(self.cholesterol),
            float(self.fasting_blood_sugar),
            float(self.resting_ecg),
            float(self.max_heart_rate),
            float(self.exercise_induced_angina),
            float(self.st_depression),
            float(self.st_slope),
            float(self.major_vessels),
            float(self.thalassemia),
        ]


class AssistantRequest(StrictModel):
    message: str = Field(min_length=1, max_length=600)


class AssessmentSummary(BaseModel):
    id: int
    age: int | None
    sex: int | None
    resting_blood_pressure: int | None
    cholesterol: int | None
    max_heart_rate: int | None
    risk_percentage: float
    risk_level: str
    disease_votes: int
    total_models: int
    model_version: str
    integrity_verified: bool
    created_at: datetime


class AssessmentDetail(AssessmentSummary):
    clinical_data: dict[str, Any]
    model_breakdown: dict[str, Any]
    precautions: dict[str, Any]
    diet_plan: dict[str, Any]
    diagnosis: str
    disclaimer: str


# ==================== ADMIN ====================

class AdminUserUpdate(StrictModel):
    role: Literal["user", "admin"] | None = None
    is_active: bool | None = None
    unlock: bool = False
