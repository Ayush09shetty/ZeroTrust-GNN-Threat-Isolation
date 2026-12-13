from django.db import models


class Device(models.Model):
	ip = models.GenericIPAddressField(unique=True, db_index=True)
	name = models.CharField(max_length=255, blank=True, default="")
	mac = models.CharField(max_length=64, blank=True, default="")
	vendor = models.CharField(max_length=255, blank=True, default="")
	risk_score = models.FloatField(default=0.0)
	status = models.CharField(max_length=32, default="safe")
	last_seen = models.DateTimeField(auto_now=True)

	class Meta:
		ordering = ["-last_seen"]
		indexes = [
			models.Index(fields=["status"]),
			models.Index(fields=["last_seen"]),
		]

	def __str__(self):
		return f"{self.ip} ({self.status})"


class FlowLog(models.Model):
	src_ip = models.GenericIPAddressField(db_index=True)
	dst_ip = models.GenericIPAddressField(db_index=True)
	src_port = models.PositiveIntegerField(null=True, blank=True)
	dst_port = models.PositiveIntegerField(null=True, blank=True)
	protocol = models.CharField(max_length=32, db_index=True)
	packets = models.PositiveIntegerField(default=0)
	bytes = models.BigIntegerField(default=0)
	duration = models.FloatField(default=0.0)
	timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

	class Meta:
		ordering = ["-timestamp"]
		indexes = [
			models.Index(fields=["protocol", "timestamp"]),
			models.Index(fields=["src_ip", "dst_ip"]),
		]

	def __str__(self):
		return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({self.protocol})"


class NetworkTrafficLog(models.Model):
	src_ip = models.GenericIPAddressField(null=True, blank=True)
	dst_ip = models.GenericIPAddressField(null=True, blank=True)
	protocol = models.CharField(max_length=32, blank=True, default="")
	source_port = models.PositiveIntegerField(null=True, blank=True)
	destination_port = models.PositiveIntegerField(null=True, blank=True)
	flow_duration = models.BigIntegerField(null=True, blank=True)
	packets = models.PositiveIntegerField(default=0)
	bytes = models.BigIntegerField(default=0)
	features = models.JSONField(default=dict, blank=True)
	raw_record = models.JSONField(default=dict, blank=True)
	created_at = models.DateTimeField(auto_now_add=True)

	class Meta:
		ordering = ["-created_at"]
		indexes = [
			models.Index(fields=["created_at"]),
			models.Index(fields=["src_ip"]),
			models.Index(fields=["dst_ip"]),
		]

	def __str__(self):
		return f"{self.src_ip} -> {self.dst_ip} ({self.protocol})"
