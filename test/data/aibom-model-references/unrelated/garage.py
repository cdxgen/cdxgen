from django.db import migrations

from garage import Car

CAR = "Tesla-Y"
Car(model=CAR)
Car(model="Tesla-Y")
load_data(model="airports")
migrations.RemoveField(model_name="profile", name="x")
