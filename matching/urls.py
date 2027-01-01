from django.urls import path

from . import views

urlpatterns = [
    path("cves/products/", views.nvdproduct_list, name="nvdproduct_list"),
    path("cves/products/automatic/", views.nvdproduct_automatic, name="nvdproduct_automatic"),
    path("cves/products/<int:pk>/", views.nvdproduct_match, name="nvdproduct_match"),
]
