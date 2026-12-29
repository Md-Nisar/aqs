fn main() {
    // Trigger recompilation of `sqlx::migrate!()` whenever migrations change.
    println!("cargo::rerun-if-changed=migrations");
}
