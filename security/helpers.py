"""Small helpers shared by several apps."""
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.utils.http import content_disposition_header

from .validators import validate_page_number


def paginate(request, queryset, per_page=10):
    """Pagination with a checked page number (Lecture 4: index boundary checking)."""
    paginator = Paginator(queryset, per_page)
    page_number = validate_page_number(request.GET.get("page"), paginator.num_pages)
    return paginator.page(page_number)


def file_download_response(data, content_type, original_name):
    """
    Send file bytes as a download (Lectures 7 and 9):
    - Content-Disposition: attachment -> the browser saves the file, it never runs or renders it inline
    - X-Content-Type-Options: nosniff (set globally) -> the browser trusts our content type
    """
    response = HttpResponse(data, content_type=content_type)
    response["Content-Disposition"] = content_disposition_header(as_attachment=True, filename=original_name)
    response["Cache-Control"] = "no-store"
    return response
