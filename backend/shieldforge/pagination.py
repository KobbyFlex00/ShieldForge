from rest_framework.pagination import PageNumberPagination


class StandardPagination(PageNumberPagination):
    """50 per page by default; clients may ask for up to 200 with ?page_size=. DRF's stock class ignores
    page_size, which silently cut every list at 50 items."""

    page_size = 50
    page_size_query_param = "page_size"
    max_page_size = 200
