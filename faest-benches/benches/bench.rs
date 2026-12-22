use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use faest::*;
use rand::{RngExt, SeedableRng, rngs::StdRng};
use signature::{RandomizedSigner, Signer, Verifier};

const NUM_INPUTS: u64 = 30;

fn benchmark<KP, UKP, S>(c: &mut Criterion, name: &str)
where
    KP: KeypairGenerator + Signer<S> + RandomizedSigner<S>,
    UKP: Signer<S> + for<'a> From<&'a KP>,
    KP::VerifyingKey: Verifier<S>,
{
    let mut rng = rand::rng();

    // Deterministically pick message-randomness pairs to have reproducible benches
    let bench_inputs: Vec<_> = (0..NUM_INPUTS)
        .map(|i| {
            let mut rng = StdRng::seed_from_u64(i);
            let kp = KP::generate(&mut rng);
            let message = rng.random::<[u8; 32]>();
            (kp, message)
        })
        .collect();

    let mut c = c.benchmark_group(name);

    c.bench_function("keygen", |b| b.iter(|| black_box(KP::generate(&mut rng))));

    let mut bench_inputs_iter = bench_inputs.iter().cycle();
    c.bench_function("sign", |b| {
        b.iter(|| {
            let (kp, message) = bench_inputs_iter.next().unwrap();
            black_box(kp.sign(message))
        });
    });

    let mut bench_inputs_iter = bench_inputs.iter().cycle();
    c.bench_function("sign (randomized)", |b| {
        b.iter(|| {
            let (kp, message) = bench_inputs_iter.next().unwrap();
            black_box(kp.sign_with_rng(&mut rng, message))
        });
    });

    let mut bench_inputs_iter = bench_inputs.iter().cycle();
    c.bench_function("sign (unpacked)", |b| {
        b.iter_batched_ref(
            || {
                let (kp, message) = bench_inputs_iter.next().unwrap();
                (UKP::from(&kp), *message)
            },
            |(kp, message)| black_box(kp.sign(message)),
            criterion::BatchSize::PerIteration,
        );
    });

    let mut bench_inputs_iter = bench_inputs.iter().cycle();
    c.bench_function("verify", |b| {
        b.iter_batched_ref(
            || {
                let (kp, message) = bench_inputs_iter.next().unwrap();
                (kp.verifying_key(), *message, kp.sign(message))
            },
            |(vk, message, signature)| black_box(vk.verify(message, &signature)),
            criterion::BatchSize::PerIteration,
        );
    });
}

fn faest_benchmark(c: &mut Criterion) {
    benchmark::<FAEST128fSigningKey, FAEST128fUnpackedSigningKey, FAEST128fSignature>(
        c,
        "FAEST-128f",
    );
    benchmark::<FAEST128sSigningKey, FAEST128sUnpackedSigningKey, FAEST128sSignature>(
        c,
        "FAEST-128s",
    );
    benchmark::<FAEST192fSigningKey, FAEST192fUnpackedSigningKey, FAEST192fSignature>(
        c,
        "FAEST-192f",
    );
    benchmark::<FAEST192sSigningKey, FAEST192sUnpackedSigningKey, FAEST192sSignature>(
        c,
        "FAEST-192s",
    );
    benchmark::<FAEST256fSigningKey, FAEST256fUnpackedSigningKey, FAEST256fSignature>(
        c,
        "FAEST-256f",
    );
    benchmark::<FAEST256sSigningKey, FAEST256sUnpackedSigningKey, FAEST256sSignature>(
        c,
        "FAEST-256s",
    );
    benchmark::<FAESTEM128fSigningKey, FAESTEM128fUnpackedSigningKey, FAESTEM128fSignature>(
        c,
        "FAEST-EM-128f",
    );
    benchmark::<FAESTEM128sSigningKey, FAESTEM128sUnpackedSigningKey, FAESTEM128sSignature>(
        c,
        "FAEST-EM-128s",
    );
    benchmark::<FAESTEM192fSigningKey, FAESTEM192fUnpackedSigningKey, FAESTEM192fSignature>(
        c,
        "FAEST-EM-192f",
    );
    benchmark::<FAESTEM192sSigningKey, FAESTEM192sUnpackedSigningKey, FAESTEM192sSignature>(
        c,
        "FAEST-EM-192s",
    );
    benchmark::<FAESTEM256fSigningKey, FAESTEM256fUnpackedSigningKey, FAESTEM256fSignature>(
        c,
        "FAEST-EM-256f",
    );
    benchmark::<FAESTEM256sSigningKey, FAESTEM256sUnpackedSigningKey, FAESTEM256sSignature>(
        c,
        "FAEST-EM-256s",
    );
}

criterion_group!(benches, faest_benchmark);
criterion_main!(benches);
