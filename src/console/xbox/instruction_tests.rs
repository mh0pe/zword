// Synthetic, hand-encoded vectors. New paths must emit an actual effect;
// validation of compiled results is independent of this decoder check.
use super::*;

#[test]
fn implicit_operands_and_pentium_aliases() {
    for bytes in [
        &[0xf7, 0xe1][..],
        &[0xf7, 0xe9],
        &[0x66, 0xf7, 0xe1],
        &[0xf6, 0xf1],
        &[0x66, 0xf7, 0xf1],
        &[0x66, 0xc1, 0xc0, 8],
        &[0xc0, 0xc0, 3],
        &[0x0f, 0xc8],
        &[0x0f, 0xa4, 0xc8, 8],
        &[0x0f, 0xad, 0xc8],
        &[0x0f, 0xa3, 0x08],
        &[0x0f, 0xba, 0xe8, 7],
        &[0x0f, 0xb3, 0xc8],
        &[0x0f, 0xbd, 0xc1],
        &[0xf3, 0x0f, 0xbc, 0xc1],
        &[0x87, 0x08],
        &[0xf0, 0x0f, 0xb1, 0x11],
        &[0xf3, 0xa5],
        &[0xf3, 0xaa],
        &[0xf2, 0xae],
        &[0xf3, 0xa6],
        &[0xfc],
        &[0xfa],
        &[0x9c],
        &[0x0f, 0xae, 0xf8],
        &[0x0f, 0x18, 0x00],
        &[0x9d],
        &[0x66, 0x0f, 0xaf, 0xc1],
        &[0x66, 0x6b, 0xc1, 0xff],
    ] {
        let step = lift(bytes, 0x10000).unwrap_or_else(|e| panic!("{bytes:x?}: {e}"));
        assert_eq!(step.len as usize, bytes.len());
        assert!(!step.c.is_empty());
    }
    // Pentium III treats F3 0F BC as BSF, not TZCNT.
    let alias = lift(&[0xf3, 0x0f, 0xbc, 0xc1], 0).unwrap();
    assert_eq!(alias.c, lift(&[0x0f, 0xbc, 0xc1], 0).unwrap().c);
    assert_eq!(alias.writes, 0);
    assert_eq!(lift(&[0xf3, 0xa5], 0).unwrap().writes, 0);
    assert!(lift(&[0x67, 0xf3, 0xa5], 0).is_err());
    assert!(lift(&[0xf2, 0x0f, 0x10, 0xc1], 0).is_err()); // MOVSD xmm0,xmm1 is not MOVS.
}

#[test]
fn extra_floating_operations() {
    for bytes in [
        &[0x0f, 0x12, 0x00][..],
        &[0x0f, 0x13, 0x00],
        &[0x0f, 0x16, 0xc1],
        &[0x0f, 0x12, 0xc1],
        &[0x0f, 0x2b, 0x00],
        &[0xf3, 0x0f, 0xc2, 0xc1, 2],
        &[0xd9, 0xf0],
        &[0xd9, 0xfd],
        &[0xd9, 0xf3],
        &[0xd9, 0xf5],
        &[0xd9, 0xf8],
        &[0xda, 0xc9],
        &[0xdb, 0xd1],
        &[0xd9, 0xf1],
        &[0xdf, 0x38],
    ] {
        let step = lift(bytes, 0x10000).unwrap_or_else(|e| panic!("{bytes:x?}: {e}"));
        assert_eq!(step.len as usize, bytes.len());
        assert!(!step.c.is_empty());
    }
}

#[test]
fn services_and_traps_do_not_become_nops() {
    assert!(matches!(lift(&[0x0f,0xa2],0).unwrap().flow,Flow::Service(id) if id=="xbox.cpuid"));
    assert!(matches!(lift(&[0x0f,0x31],0).unwrap().flow,Flow::Service(id) if id=="xbox.rdtsc"));
    assert!(matches!(lift(&[0xf,0x09],0).unwrap().flow,Flow::Service(id) if id=="xbox.wbinvd"));
    assert!(matches!(lift(&[0xf4],0).unwrap().flow,Flow::Service(id) if id=="xbox.hlt"));
    assert!(matches!(lift(&[0xcc], 0).unwrap().flow, Flow::Trap));
}
