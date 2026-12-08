# Python 시큐어코딩 가이드 2022 — 캡슐화 2 제거되지 않고 남은 디버그 코드 (safe)
from django.urls import reverse_lazy
from django.utils.text import format_lazy

DEBUG = False

ROOT_URLCONF = 'test.urls'
SITE_ID = 1

DATABASES = {
 'default': {
  'ENGINE': 'django.db.backends.sqlite3',
  'NAME': ':memory:',
 }
}
