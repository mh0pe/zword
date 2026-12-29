use std::collections::BTreeMap;
pub type Res<T> = Result<T, String>;
pub struct Image {
    pub entry: u32,
    pub sections: Vec<(u32, Vec<u8>)>,
    pub symbols: BTreeMap<u32, String>,
}
impl Image {
    pub fn bytes(&self, pc: u32) -> Option<&[u8]> {
        self.sections.iter().find_map(|(base, b)| {
            let s = b.get(pc.checked_sub(*base)? as usize..)?;
            (!s.is_empty()).then_some(s)
        })
    }
}
pub struct Step {
    pub len: u32,
    pub c: String,
    pub flow: Flow,
    pub reads: u32,
    pub writes: u32,
}
#[derive(Debug, Clone)]
pub enum Flow {
    Next,
    Trap,
    Service(String),
    TailService(String),
    Return,
    CondReturn(String),
    Jump(u32),
    Branch(String, u32),
    Call(u32),
    Indirect(String),
    IndirectCall(String),
    Likely(String, u32),
}
pub fn mask(n: u32) -> u32 {
    1u32 << n
}

mod analysis;
mod bindings;
pub use bindings::{Bindings, read_bindings};
mod emit;
pub mod power;
pub mod ps2;
mod resolve;
pub mod xbox;
pub use analysis::{Layout, analyze};
pub use emit::{generate, module};
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum Target {
    Power,
    Ps2,
    Xbox,
}
impl Target {
    pub fn load(self, b: &[u8]) -> Res<Image> {
        match self {
            Self::Power => power::load(b),
            Self::Ps2 => ps2::load(b),
            Self::Xbox => xbox::load(b),
        }
    }
    pub fn lift(self, image: &Image, pc: u32) -> Res<Step> {
        if self != Self::Xbox && pc & 3 != 0 {
            return Err(format!("misaligned PC {pc:#x}"));
        }
        let b = image
            .bytes(pc)
            .ok_or_else(|| format!("unmapped PC {pc:#x}"))?;
        let step = match self {
            Self::Power => power::lift(b, pc)?,
            Self::Ps2 => ps2::lift(b, pc)?,
            Self::Xbox => {
                let mut inst = xbox::lift(b, pc)?;
                xbox::annotate(image, b, &mut inst);
                inst
            }
        };
        if step.len == 0 || step.len as usize > b.len() || (self != Self::Xbox && step.len != 4) {
            return Err("bad instruction length".into());
        }
        Ok(step)
    }
}

mod objects;

/// Resolve only observed slot offsets. The caller supplies the address point,
/// never a guessed RTTI prefix. Values remain candidates: the guest's actual
/// register expression still selects its target during replay.
pub fn virtual_targets(
    layout: &Layout,
    img: &Image,
    tables: &Image,
    addresses: &[u32],
) -> Res<(Vec<u32>, serde_json::Value)> {
    let report = objects::recover(layout, img);
    let slots = report["virtual_call_candidates"]
        .as_array()
        .ok_or("virtual call evidence")?;
    if slots.len().saturating_mul(addresses.len()) > 4096 {
        return Err("too many vtable bindings".into());
    }
    let mut entries = std::collections::BTreeSet::new();
    let mut bindings = Vec::new();
    for a in addresses {
        for row in slots {
            let slot = row["slot"].as_u64().ok_or("invalid vtable slot")? as u32;
            let cell = a
                .checked_add(slot.checked_mul(4).ok_or("slot overflow")?)
                .ok_or("slot address overflow")?;
            let b = tables
                .bytes(cell)
                .and_then(|b| b.get(..4))
                .ok_or_else(|| format!("vtable slot {cell:#x} is not mapped"))?;
            let w: [u8; 4] = b.try_into().map_err(|_| "truncated slot")?;
            let target = if layout.arch == Target::Power {
                u32::from_be_bytes(w)
            } else {
                u32::from_le_bytes(w)
            };
            layout
                .arch
                .lift(img, target)
                .map_err(|e| format!("vtable target {target:#x}: {e}"))?;
            entries.insert(target);
            bindings.push(serde_json::json!({"call":row["call"],"slot":slot,"address_point":a,"target":target,"symbol":img.symbols.get(&target)}));
        }
    }
    if entries.is_empty() {
        return Err("no observed virtual calls for these tables".into());
    }
    Ok((
        entries.into_iter().collect(),
        serde_json::Value::Array(bindings),
    ))
}
