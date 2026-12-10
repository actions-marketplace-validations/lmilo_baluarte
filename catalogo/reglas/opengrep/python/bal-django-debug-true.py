import os

# ruleid: bal-django-debug-true
DEBUG = True
# ruleid: bal-django-debug-true
DEBUG = os.getenv("DJANGO_DEBUG", "True")
# ok: bal-django-debug-true
DEBUG = os.getenv("DJANGO_DEBUG", "False") == "True"
# ok: bal-django-debug-true
DEBUG = False
