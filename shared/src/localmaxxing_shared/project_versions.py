"""Closed compatibility envelope shared by the updater and project readers."""
PROJECT_STORAGE_CONTRACT = {"protocol": 1, "minimum_read_version": 0,
    "maximum_read_version": 1, "write_version": 1, "maintenance_barrier": 1}
PROJECT_FORMAT = {"schema_version": 1, "format": "localmaxxing_project", "storage_version": 1}
