from django.db import models

class IDSStatus(models.Model):
    is_active = models.BooleanField(default=False)

class TrafficData(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    total_packets = models.IntegerField(default=0)
    normal_packets = models.IntegerField(default=0)
    anomaly_packets = models.IntegerField(default=0)

class EmailSettings(models.Model):
    email_sender = models.EmailField(default="default@example.com")
    email_password = models.CharField(max_length=255)
    email_recipient = models.EmailField(default="recipient@example.com")
    smtp_server = models.CharField(max_length=255, default="smtp.example.com")
    smtp_port = models.IntegerField(default=587)


class IDSSettings(models.Model):
    detect_internal = models.BooleanField(default=False)

    @classmethod
    def get_settings(cls):
        return cls.objects.first() or cls.objects.create()

class NormalPacket(models.Model):
    source_ip = models.GenericIPAddressField()
    destination_ip = models.GenericIPAddressField()
    protocol = models.CharField(max_length=20)
    service = models.CharField(max_length=50, blank=True)
    flag = models.CharField(max_length=20, blank=True, default="")
    duration = models.FloatField(default=0)
    src_bytes = models.IntegerField(default=0)
    dst_bytes = models.IntegerField(default=0)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Normal Packet #{self.id}"

#Incident/acknowledgement workflow
class AnomalyPacket(models.Model):
    class Status(models.TextChoices):
        NEW = "NEW", "New"
        ACKNOWLEDGED = "ACKNOWLEDGED", "Acknowledged"
        RESOLVED = "RESOLVED", "Resolved"

    source_ip = models.GenericIPAddressField()
    destination_ip = models.GenericIPAddressField()
    protocol = models.CharField(max_length=20)
    service = models.CharField(max_length=50, blank=True)
    flag = models.CharField(max_length=20, blank=True, default="")
    duration = models.FloatField(default=0)
    src_bytes = models.IntegerField(default=0)
    dst_bytes = models.IntegerField(default=0)
    severity = models.CharField(max_length=20, default="UNKNOWN")
    confidence = models.FloatField(default=0)
    timestamp = models.DateTimeField(auto_now_add=True)
    manual_anomaly_reclassification = models.BooleanField(default=False)

    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Anomaly Packet #{self.id}"