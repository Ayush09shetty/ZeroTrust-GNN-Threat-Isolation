from django.contrib import admin
from .models import NetworkTrafficLog

@admin.register(NetworkTrafficLog)
class NetworkTrafficLogAdmin(admin.ModelAdmin):
	list_display = ("id", "src_ip", "dst_ip", "protocol", "source_port", "destination_port", "created_at")
	search_fields = ("src_ip", "dst_ip", "protocol")
	list_filter = ("protocol", "created_at")
