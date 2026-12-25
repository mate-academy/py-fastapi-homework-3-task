from datetime import date, datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from database.models import MovieStatusEnum


def _add_one_year(d: date) -> date:
    try:
        return d.replace(year=d.year + 1)
    except ValueError:
        return d.replace(month=2, day=28, year=d.year + 1)


def _extract_names(items: Any) -> Any:
    if items is None or not isinstance(items, (list, tuple, set)):
        return items
    result = []
    for item in items:
        if isinstance(item, str):
            result.append(item)
        else:
            name = getattr(item, "name", None)
            if name is not None:
                result.append(name)
    return result


def validate_release_date(value: Optional[date]) -> Optional[date]:
    if value is None:
        return None
    today = datetime.now(timezone.utc).date()
    if value > _add_one_year(today):
        raise ValueError("Release date cannot be more than one year in the future.")
    return value


def normalize_country(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    normalized = value.strip().upper()
    if not normalized:
        raise ValueError("Country cannot be empty.")
    return normalized


class NamedEntitySchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str


class CountrySchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    code: str
    name: Optional[str] = None


class MovieListItemSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    date: date
    score: Optional[float] = None
    overview: Optional[str] = None


class MovieBaseSchema(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    date: date
    status: MovieStatusEnum
    country: str = Field(..., min_length=1, max_length=100)

    _validate_date = field_validator("date")(validate_release_date)
    _normalize_country = field_validator("country")(normalize_country)


class MovieCreateSchema(MovieBaseSchema):
    score: Optional[float] = None
    overview: Optional[str] = None
    budget: Optional[float] = None
    revenue: Optional[float] = None
    genres: list[str] = Field(default_factory=list)
    actors: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)


class MovieUpdateSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    date: Optional[date] = None
    status: Optional[MovieStatusEnum] = None
    country: Optional[str] = Field(default=None, min_length=1, max_length=100)
    score: Optional[float] = None
    overview: Optional[str] = None
    budget: Optional[float] = None
    revenue: Optional[float] = None
    genres: Optional[list[str]] = None
    actors: Optional[list[str]] = None
    languages: Optional[list[str]] = None

    @model_validator(mode="before")
    @classmethod
    def reject_explicit_nulls(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for field_name in cls.model_fields:
                if field_name in data and data[field_name] is None:
                    raise ValueError(f"Field '{field_name}' cannot be null.")
        return data

    _validate_date = field_validator("date")(validate_release_date)
    _normalize_country = field_validator("country")(normalize_country)


class MovieDetailSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    date: date
    status: MovieStatusEnum
    country: CountrySchema
    score: Optional[float] = None
    overview: Optional[str] = None
    budget: Optional[float] = None
    revenue: Optional[float] = None
    genres: list[NamedEntitySchema] = Field(default_factory=list)
    actors: list[NamedEntitySchema] = Field(default_factory=list)
    languages: list[NamedEntitySchema] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def normalize_orm_relations(cls, data: Any) -> Any:
        if isinstance(data, dict):
            return data
        return {
            "id": getattr(data, "id"),
            "name": getattr(data, "name"),
            "date": getattr(data, "date"),
            "status": getattr(data, "status"),
            "country": getattr(data, "country"),
            "score": getattr(data, "score", None),
            "overview": getattr(data, "overview", None),
            "budget": getattr(data, "budget", None),
            "revenue": getattr(data, "revenue", None),
            "genres": getattr(data, "genres", None) or [],
            "actors": getattr(data, "actors", None) or [],
            "languages": getattr(data, "languages", None) or [],
        }


MovieResponseSchema = MovieDetailSchema


class MovieListResponseSchema(BaseModel):
    movies: list[MovieListItemSchema]
    prev_page: Optional[str] = None
    next_page: Optional[str] = None
    total_items: int
    total_pages: int
    page: int
    per_page: int


class MovieUpdateResponseSchema(BaseModel):
    detail: str
