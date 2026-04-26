from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import User, EmailVerification, Web3Address, Web3LoginChallenge

admin.site.register(User, UserAdmin)


admin.site.register(EmailVerification)
admin.site.register(Web3Address)
admin.site.register(Web3LoginChallenge)
