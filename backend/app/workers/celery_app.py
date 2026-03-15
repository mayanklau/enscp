"""Celery application and async task workers."""
from celery import Celery
from celery.schedules import crontab
from app.config import settings

celery_app = Celery(
    "enscp",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        # Weekly fine-tune trigger (runs on Saturday midnight UTC)
        "weekly-fine-tune": {
            "task": "app.workers.tasks.trigger_fine_tune_cycle",
            "schedule": crontab(hour=0, minute=0, day_of_week=6),
        },
        # Continuous model evaluation (daily)
        "daily-eval": {
            "task": "app.workers.tasks.run_model_evaluation",
            "schedule": crontab(hour=2, minute=0),
        },
        # Compliance score refresh (every 4 hours)
        "compliance-refresh": {
            "task": "app.workers.tasks.refresh_compliance_scores",
            "schedule": crontab(minute=0, hour="*/4"),
        },
    },
)
