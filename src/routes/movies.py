from math import ceil

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from database import get_db
from database.models import (
    ActorModel,
    CountryModel,
    GenreModel,
    LanguageModel,
    MovieModel,
    MovieStatusEnum,
)
from schemas.movies import (
    MovieCreateSchema,
    MovieDetailSchema,
    MovieListItemSchema,
    MovieListResponseSchema,
    MovieUpdateResponseSchema,
    MovieUpdateSchema,
)

router = APIRouter(prefix="/movies", tags=["movies"])

MOVIE_NOT_FOUND_DETAIL = "Movie with the given ID was not found."

MOVIE_LOAD_OPTIONS = (
    selectinload(MovieModel.country),
    selectinload(MovieModel.genres),
    selectinload(MovieModel.actors),
    selectinload(MovieModel.languages),
)


def _duplicate_movie_detail(name: str, release_date: str) -> str:
    return (
        f"A movie with the name '{name}' "
        f"and release date '{release_date}' already exists."
    )


async def _get_or_create_country(db: AsyncSession, code: str) -> CountryModel:
    normalized_code = code.strip().upper()
    stmt = select(CountryModel).where(CountryModel.code == normalized_code)
    country = (await db.execute(stmt)).scalar_one_or_none()
    if country is None:
        country = CountryModel(code=normalized_code, name=normalized_code)
        db.add(country)
        await db.flush()
    return country


async def _get_or_create_named_entities(
    db: AsyncSession,
    model: type[GenreModel | ActorModel | LanguageModel],
    names: list[str],
) -> list[GenreModel | ActorModel | LanguageModel]:
    entities = []
    seen: set[str] = set()
    for raw_name in names:
        clean_name = raw_name.strip()
        if not clean_name or clean_name in seen:
            continue
        seen.add(clean_name)
        stmt = select(model).where(model.name == clean_name)
        entity = (await db.execute(stmt)).scalar_one_or_none()
        if entity is None:
            entity = model(name=clean_name)
            db.add(entity)
            await db.flush()
        entities.append(entity)
    return entities


async def _get_movie_with_relations(
    db: AsyncSession, movie_id: int
) -> MovieModel | None:
    stmt = (
        select(MovieModel)
        .where(MovieModel.id == movie_id)
        .options(*MOVIE_LOAD_OPTIONS)
    )
    return (await db.execute(stmt)).scalar_one_or_none()


@router.get("/", response_model=MovieListResponseSchema)
async def list_movies(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=10, ge=1, le=100),
    status_filter: MovieStatusEnum | None = Query(default=None, alias="status"),
    db: AsyncSession = Depends(get_db),
) -> MovieListResponseSchema:
    filters = []
    if status_filter is not None:
        filters.append(MovieModel.status == status_filter)

    total_stmt = select(func.count()).select_from(MovieModel).where(*filters)
    total_items = (await db.execute(total_stmt)).scalar_one()
    total_pages = ceil(total_items / per_page) if total_items else 0

    if total_pages == 0 or page > total_pages:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No movies found.",
        )

    stmt = (
        select(MovieModel)
        .where(*filters)
        .options(*MOVIE_LOAD_OPTIONS)
        .order_by(MovieModel.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    movies = (await db.execute(stmt)).scalars().all()

    prev_page = (
        f"/theater/movies/?page={page - 1}&per_page={per_page}"
        if page > 1
        else None
    )
    next_page = (
        f"/theater/movies/?page={page + 1}&per_page={per_page}"
        if page < total_pages
        else None
    )

    return MovieListResponseSchema(
        movies=[MovieListItemSchema.model_validate(m) for m in movies],
        prev_page=prev_page,
        next_page=next_page,
        total_items=total_items,
        total_pages=total_pages,
        page=page,
        per_page=per_page,
    )


@router.get("/{movie_id}/", response_model=MovieDetailSchema)
async def get_movie(
    movie_id: int,
    db: AsyncSession = Depends(get_db),
) -> MovieDetailSchema:
    movie = await _get_movie_with_relations(db, movie_id)
    if movie is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=MOVIE_NOT_FOUND_DETAIL,
        )
    return MovieDetailSchema.model_validate(movie)


@router.post(
    "/",
    response_model=MovieDetailSchema,
    status_code=status.HTTP_201_CREATED,
)
async def create_movie(
    payload: MovieCreateSchema,
    db: AsyncSession = Depends(get_db),
) -> MovieDetailSchema:
    duplicate_stmt = select(MovieModel.id).where(
        MovieModel.name == payload.name,
        MovieModel.date == payload.date,
    )
    if (await db.execute(duplicate_stmt)).scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_duplicate_movie_detail(payload.name, payload.date.isoformat()),
        )

    country = await _get_or_create_country(db, payload.country)
    movie_data = payload.model_dump(
        exclude={"country", "genres", "actors", "languages"}
    )
    movie = MovieModel(**movie_data, country_id=country.id)

    if payload.genres:
        movie.genres = await _get_or_create_named_entities(
            db, GenreModel, payload.genres
        )
    if payload.actors:
        movie.actors = await _get_or_create_named_entities(
            db, ActorModel, payload.actors
        )
    if payload.languages:
        movie.languages = await _get_or_create_named_entities(
            db, LanguageModel, payload.languages
        )

    db.add(movie)

    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input data.",
        )

    reloaded_movie = await _get_movie_with_relations(db, movie.id)
    assert reloaded_movie is not None
    return MovieDetailSchema.model_validate(reloaded_movie)


@router.patch("/{movie_id}/", response_model=MovieUpdateResponseSchema)
async def update_movie(
    movie_id: int,
    payload: MovieUpdateSchema,
    db: AsyncSession = Depends(get_db),
) -> MovieUpdateResponseSchema:
    movie = await _get_movie_with_relations(db, movie_id)
    if movie is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=MOVIE_NOT_FOUND_DETAIL,
        )

    update_data = payload.model_dump(exclude_unset=True)
    if not update_data:
        return MovieUpdateResponseSchema(detail="Movie updated successfully.")

    new_name = update_data.get("name", movie.name)
    new_date = update_data.get("date", movie.date)
    if new_name != movie.name or new_date != movie.date:
        duplicate_stmt = select(MovieModel.id).where(
            MovieModel.name == new_name,
            MovieModel.date == new_date,
            MovieModel.id != movie_id,
        )
        if (await db.execute(duplicate_stmt)).scalar_one_or_none() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_duplicate_movie_detail(new_name, new_date.isoformat()),
            )

    if "country" in update_data:
        country = await _get_or_create_country(db, update_data.pop("country"))
        movie.country_id = country.id
    if "genres" in update_data:
        movie.genres = await _get_or_create_named_entities(
            db, GenreModel, update_data.pop("genres")
        )
    if "actors" in update_data:
        movie.actors = await _get_or_create_named_entities(
            db, ActorModel, update_data.pop("actors")
        )
    if "languages" in update_data:
        movie.languages = await _get_or_create_named_entities(
            db, LanguageModel, update_data.pop("languages")
        )

    for field, value in update_data.items():
        setattr(movie, field, value)

    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input data.",
        )

    return MovieUpdateResponseSchema(detail="Movie updated successfully.")


@router.delete("/{movie_id}/", status_code=status.HTTP_204_NO_CONTENT)
async def delete_movie(
    movie_id: int,
    db: AsyncSession = Depends(get_db),
) -> Response:
    movie = await db.get(MovieModel, movie_id)
    if movie is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=MOVIE_NOT_FOUND_DETAIL,
        )

    await db.delete(movie)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
