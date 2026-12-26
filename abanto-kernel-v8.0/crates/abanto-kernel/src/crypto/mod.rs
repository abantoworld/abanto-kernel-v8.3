pub mod pqc_trng;

pub use pqc_trng::{
    derive_lattice_secret, init_boot_entropy, pqc_root_secret_words, trng_is_seeded, PqcRootSecret,
};
