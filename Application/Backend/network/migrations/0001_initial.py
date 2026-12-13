from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="NetworkTrafficLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("src_ip", models.GenericIPAddressField(blank=True, null=True)),
                ("dst_ip", models.GenericIPAddressField(blank=True, null=True)),
                ("protocol", models.CharField(blank=True, default="", max_length=32)),
                ("source_port", models.PositiveIntegerField(blank=True, null=True)),
                ("destination_port", models.PositiveIntegerField(blank=True, null=True)),
                ("flow_duration", models.BigIntegerField(blank=True, null=True)),
                ("packets", models.PositiveIntegerField(default=0)),
                ("bytes", models.BigIntegerField(default=0)),
                ("features", models.JSONField(blank=True, default=dict)),
                ("raw_record", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={
                "ordering": ["-created_at"],
            },
        ),
        migrations.AddIndex(
            model_name="networktrafficlog",
            index=models.Index(fields=["created_at"], name="network_net_created_bf31e5_idx"),
        ),
        migrations.AddIndex(
            model_name="networktrafficlog",
            index=models.Index(fields=["src_ip"], name="network_net_src_ip_867fda_idx"),
        ),
        migrations.AddIndex(
            model_name="networktrafficlog",
            index=models.Index(fields=["dst_ip"], name="network_net_dst_ip_008b24_idx"),
        ),
    ]
