from django import template

register = template.Library()


@register.filter
def humanize_event(value):
    text = str(value or "")
    if "_" not in text:
        return text
    return text.replace("_", " ").title()
