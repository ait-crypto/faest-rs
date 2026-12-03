use faest_vole_table_gen::generate_all;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build/vole_tables");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out.join("vole_tables.rs"), generate_all())
        .expect("write generated VOLE tables");
}
