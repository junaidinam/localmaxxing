"""Reader protocol identity, independent of the application's display version.

Historical manifests need no rewrite: schema/profile selects the reader. Strict
package and capability validation remains authoritative for each document.
"""
def reader_capabilities():
    return {"protocol": "lmxapp-reader-v1", "revision": 2,
            "profiles": {"static-web-v1": [1], "python-stdlib-web-v1": [1],
                         "python-handler-web-v2": [2], "static-records-web-v1": [3]},
            "legacy_mapping": "manifest-schema-and-runtime-profile",
            "optional_empty_fields": ["data_migrations"],
            "activation_schemas": [2, 3],
            "assurance": "reader_support_not_native_qualification"}
