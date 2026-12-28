import LeanNative.Transform.WordPeephole
import Std

/- Models of the six engineering obligations. A successful check does not
   establish that any Rust implementation discharges their hypotheses. -/
namespace ZwordAudit
variable {K V C : Type}

-- Sharing one pure answer is sound when the key covers all observable inputs.
theorem sharedAnswer (run : K → V) (q : K) (qs : List K)
    (same : ∀ k ∈ qs, run k = run q) :
    qs.map run = qs.map (fun _ => run q) :=
  List.map_congr_left same

-- Test all decoded fields, including partial/failed states and provenance.
theorem compactRoundTrip (pack : V → C) (unpack : C → V)
    (lossless : ∀ v, unpack (pack v) = v) (rows : List V) :
    (rows.map pack).map unpack = rows := by
  induction rows with
  | nil => rfl
  | cons v vs ih => simp [lossless, ih]

-- The SSA phi arena stores consecutive rows in one list. Adjacent end offsets
-- give an exact slice even when the row or its neighbors are empty.
theorem phiSlice (pre row post : List V) :
    ((pre ++ row ++ post).drop pre.length).take ((pre.length + row.length) - pre.length) = row := by
  simp [List.append_assoc]

-- Frame inference scans the sorted offsets for first >= end or > offset.
-- Both can use an indexed partition when the skipped prefix has no hit
-- and the suffix is either empty or starts with a hit.
theorem firstAfterBoundary (p : K → Bool) (pre post : List K)
    (skip : ∀ k ∈ pre, p k = false) (ready : ∀ k ∈ post, p k = true) :
    (pre ++ post).find? p = post.head? := by
  induction pre with
  | nil =>
    cases post with
    | nil => rfl
    | cons k ks => simp [ready k (by simp)]
  | cons k ks ih =>
    have h : p k = false := skip k (by simp)
    have rest : ∀ j ∈ ks, p j = false := fun j hj => skip j (by simp [hj])
    simp [h, ih rest]

-- Groups can be staged independently if committed in the original order.
theorem orderedPublish (stage : K → V) (xs ys : List K) :
    xs.map stage ++ ys.map stage = (xs ++ ys).map stage :=
  (List.map_append).symm

-- A hit must be certified against the current inputs and build identity.
def reuse (fresh : K → V) (cache : K → Option V) (k : K) : V :=
  (cache k).getD (fresh k)

theorem persistentReuse (fresh : K → V) (cache : K → Option V)
    (valid : ∀ k v, cache k = some v → v = fresh k) (k : K) :
    reuse fresh cache k = fresh k := by
  unfold reuse
  cases h : cache k with
  | none => rfl
  | some v => exact valid k v h

-- Recompute changed keys and all dependent keys marked dirty.
theorem incremental (old fresh : K → V) (dirty : K → Bool)
    (stable : ∀ k, dirty k = false → old k = fresh k) (xs : List K) :
    xs.map (fun k => if dirty k then fresh k else old k) = xs.map fresh := by
  apply List.map_congr_left
  intro k _
  cases h : dirty k with
  | false => exact stable k h
  | true => rfl

-- Compare multisets: equality of membership alone can miss duplicates.
theorem distributed (compute : K → V) (jobs : List K) (parts : List (List K))
    (exactCover : parts.flatten.Perm jobs) :
    (parts.map (List.map compute)).flatten.Perm (jobs.map compute) := by
  simpa only [List.map_flatten] using exactCover.map compute

-- Untimed differences, failures and mismatched output receive no time credit.
def saved (matched : Bool) (before after : Nat) : Nat :=
  if matched then before - after else 0

theorem positiveRequiresMatch (m : Bool) (b a : Nat) :
    0 < saved m b a ↔ m = true ∧ a < b := by
  cases m <;> simp [saved] <;> omega

end ZwordAudit

open LeanNative.IR LeanNative.IR.LNIR0 LeanNative.Transform.WordPeephole

namespace ZwordAudit

-- The original source scan identified wrapping multiplication by 2 and
-- unsigned division by 4 or 8. Check the rewrites for all inputs, including
-- overflow in the wrapping product. There is no claim about poison.
theorem multiplyByTwo (x : BitVec 64) : x * 2#64 = x <<< (1 : Nat) :=
  (BitVec.shiftLeft_eq_mul_twoPow x 1).symm

theorem divideByFour (x : BitVec 64) : x / 4#64 = x >>> (2 : Nat) :=
  BitVec.udiv_twoPow_eq_of_lt (k := 2) (by decide)

theorem divideByEight (x : BitVec 64) : x / 8#64 = x >>> (3 : Nat) :=
  BitVec.udiv_twoPow_eq_of_lt (k := 3) (by decide)

-- The masked AVR relative target includes the wrapping PC increment.
-- k is the two's-complement bit pattern after the signed-to-unsigned cast.
theorem avrRelative (pc k : BitVec 64) :
    ((pc + 2#64 + k * 2#64) &&& 8388607#64) =
    ((pc + 2#64 + (k <<< (1 : Nat))) &&& 8388607#64) := by
  rw [multiplyByTwo]

theorem fullSwitchRows (bytes certain : BitVec 64) :
    (bytes / 4#64 ≥ certain) ↔ ((bytes >>> (2 : Nat)) ≥ certain) := by
  rw [divideByFour]

-- Power scans leave a trailing partial word for the next mapped read.
theorem powerWordAdvance (atByte n : BitVec 64) :
    atByte + (n / 4#64) * 4#64 =
    atByte + ((n >>> (2 : Nat)) <<< (2 : Nat)) := by
  rw [divideByFour, BitVec.shiftLeft_eq_mul_twoPow] <;> rfl

theorem powerDescriptorAdvance (atByte n : BitVec 64) :
    atByte + (n / 8#64) * 8#64 =
    atByte + ((n >>> (3 : Nat)) <<< (3 : Nat)) := by
  rw [divideByEight, BitVec.shiftLeft_eq_mul_twoPow] <;> rfl

def wordType : Nat → Option ScalarTy
  | 8 => some .i8
  | 16 => some .i16
  | 32 => some .i32
  | 64 => some .i64
  | _ => none

def opOf (s : ScalarTy) : String → Option PrimOp
  | "udiv" => some (.udiv s)
  | "urem" => some (.urem s)
  | "mul" => some (.mul s)
  | "add" => some (.add s)
  | "sub" => some (.sub s)
  | "and" => some (.band s)
  | "or" => some (.bor s)
  | "xor" => some (.bxor s)
  | "shl" => some (.shl s)
  | "lshr" => some (.lshr s)
  | _ => none

-- One variable, one known word. Ignore poisoned/flagged instructions
-- at the extraction boundary. Accept only the stated unsigned subset.
def verdict (name : String) (width rhs : Nat) : Option String := do
  let ty ← wordType width
  let op ← opOf ty name
  guard (rhs < 2 ^ width)
  guard (!(["udiv","urem"].contains name) || rhs != 0)
  guard (!(["shl","lshr"].contains name) || rhs < width)
  let facts : WordEnv := [(1, .constWord ty (BitVec.ofNat 64 rhs))]
  return match rewriteOp facts op [0, 1] with
    | .lit _ => "literal"
    | .op .copy _ => "copy"
    | .op _ _ => "unchanged"
    | .litThenOp _ (.shl _) _ => "shift_left"
    | .litThenOp _ (.lshr _) _ => "shift_right"
    | .litThenOp _ (.band _) _ => "bit_mask"
    | _ => "other"

#guard verdict "udiv" 64 8 == some "shift_right"
#guard verdict "urem" 32 16 == some "bit_mask"
#guard verdict "udiv" 32 3 == some "unchanged"
#guard verdict "udiv" 32 0 == none
#guard verdict "shl" 8 8 == none
#guard verdict "mul" 64 0 == some "literal"
#guard saved false 100 1 == 0
#guard saved true 100 98 == 2

def process (line : String) : Option String := do
  match line.splitOn "\t" with
  | ["op",op,w,c,n] =>
    let width ← w.toNat?
    let rhs ← c.toNat?
    let count ← n.toNat?
    guard (count > 0)
    let v ← verdict op width rhs
    return line ++ "\t" ++ v
  | ["timing",_,m,b,a] =>
    guard (m == "0" || m == "1")
    let before ← b.toNat?
    let after ← a.toNat?
    return line ++ "\t" ++ toString (saved (m == "1") before after)
  | _ => none
end ZwordAudit

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "provide audit input")
  let rows ← IO.FS.lines path
  for row in rows do
    let some line := ZwordAudit.process row
      | throw (IO.userError ("unsupported audit input " ++ row))
    IO.println line
