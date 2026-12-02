# The whole gateway is the Rust library in components/ltegw_rs, app_main included. ESP-IDF needs a main component.
idf_component_register(INCLUDE_DIRS "." PRIV_REQUIRES ltegw_rs)
