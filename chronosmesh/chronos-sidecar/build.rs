/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../proto/chronos_mesh.proto");
    tonic_build::configure()
        .build_client(false)
        .compile_protos(&["../proto/chronos_mesh.proto"], &["../proto"])?;
    Ok(())
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
