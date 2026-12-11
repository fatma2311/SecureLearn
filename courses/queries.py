"""Query expressions shared by course lists."""

from django.db.models import Count, OuterRef, Subquery
from django.db.models.functions import Coalesce


def course_related_count(model):
    """Count a related model's rows without joining it into the outer course query."""
    counts = (
        model.objects.filter(course_id=OuterRef("pk")).order_by()
        .values("course_id").annotate(total=Count("pk")).values("total")
    )
    return Coalesce(Subquery(counts), 0)
