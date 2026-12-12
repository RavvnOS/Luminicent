from django.http import HttpRequest
from django.utils.html import escape
from django.utils.safestring import mark_safe

def render(request: HttpRequest):
    value = request.GET.get("name")
    mark_safe(escape(value))
