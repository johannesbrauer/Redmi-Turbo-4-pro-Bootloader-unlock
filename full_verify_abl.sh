#!/usr/bin/env bash
# full_verify_abl.sh - verify a Qualcomm signed ELF/MBN bootloader image (abl.elf)
# against a dump of your phone's stock partition.
#
# Usage: ./full_verify_abl.sh --target abl.elf --stock stock_abl.img
# Needs: bash>=4, coreutils (od dd sha*sum stat), binutils (readelf strings),
#        openssl, grep with PCRE (-P). Read-only: never touches your device.
#
# TIP: sanity-test the script first with the stock image as both arguments:
#      ./full_verify_abl.sh --target stock_abl.img --stock stock_abl.img
#      Everything should PASS. If not, the script's assumptions don't fit your
#      image layout and a FAIL on the real target means nothing.

set -u
shopt -s extglob
export LC_ALL=C

# ---------- output helpers ----------
if [[ -t 1 ]]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G=; R=; Y=; B=; N=; fi
PASS_N=0; FAIL_N=0; WARN_N=0; FAILS=()
pass() { PASS_N=$((PASS_N+1)); printf '  [%sPASS%s] %s\n' "$G" "$N" "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); FAILS+=("$*"); printf '  [%sFAIL%s] %s\n' "$R" "$N" "$*"; }
warn() { WARN_N=$((WARN_N+1)); printf '  [%sWARN%s] %s\n' "$Y" "$N" "$*"; }
info() { printf '         %s\n' "$*"; }
section() { printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }
die() { echo "ERROR: $*" >&2; exit 2; }
usage() { echo "Usage: $0 --target abl.elf --stock stock_abl.img"; }

# ---------- args ----------
TARGET=""; STOCK=""
while (( $# )); do
  case $1 in
    --target) TARGET=${2:-}; shift 2 || break ;;
    --stock)  STOCK=${2:-};  shift 2 || break ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
[[ -n $TARGET && -n $STOCK ]] || { usage; exit 2; }
[[ -r $TARGET ]] || die "cannot read --target '$TARGET'"
[[ -r $STOCK  ]] || die "cannot read --stock '$STOCK'"
for c in openssl readelf strings od dd grep sed awk stat sha256sum sha384sum mktemp tr cut; do
  command -v "$c" >/dev/null 2>&1 || die "missing required tool: $c"
done

W=$(mktemp -d /tmp/abl_verify.XXXXXX) || die "mktemp failed"
cleanup() { [[ -n ${W:-} && -d $W ]] && rm -rf -- "$W"; }
trap cleanup EXIT
trap 'echo; echo "Interrupted."; exit 130' INT TERM
mkdir -p "$W/target" "$W/stock"

# ---------- low level helpers ----------
le()   { local v; v=$(od -An -v -t "u$3" --endian=little -j "$2" -N "$3" "$1" 2>/dev/null | tr -d ' \n'); echo "${v:-0}"; }
be16() { local v; v=$(od -An -v -t u2 --endian=big -j "$2" -N 2 "$1" 2>/dev/null | tr -d ' \n'); echo "${v:-0}"; }
hexof() { od -An -v -t x1 "$1" | tr -d ' \n'; }
cut_bytes() { dd if="$1" of="$4" bs=65536 iflag=skip_bytes,count_bytes skip="$2" count="$3" status=none 2>/dev/null; }
region_hash() { # alg file off len
  dd if="$2" bs=65536 iflag=skip_bytes,count_bytes skip="$3" count="$4" status=none 2>/dev/null | "${1}sum" | cut -d' ' -f1
}
find_digest() { # hexstring digest -> byte offset (even nibble alignment)
  local rest=$1 d=$2 base=0 pre pos
  while [[ $rest == *"$d"* ]]; do
    pre=${rest%%"$d"*}; pos=$(( base + ${#pre} ))
    if (( pos % 2 == 0 )); then echo $(( pos / 2 )); return 0; fi
    base=$(( pos + 1 )); rest=${rest:$(( ${#pre} + 1 ))}
  done
  return 1
}
ptname() { case $1 in 0) echo NULL;; 1) echo LOAD;; 2) echo DYNAMIC;; 3) echo INTERP;; 4) echo NOTE;; 6) echo PHDR;; *) printf '0x%x' "$1";; esac; }
mname()  { case $1 in 40) echo ARM;; 183) echo AArch64;; 243) echo RISC-V;; *) echo "e_machine=$1";; esac; }

declare -A E   # ELF info:   E[tag,field]  E[tag,idx,field]
declare -A C   # cert info:  C[tag,field,idx]

# ---------- 1. ELF parsing ----------
parse_elf() { # file tag
  local f=$1 t=$2 cls phoff phes phnum i b type off vaddr paddr filesz memsz flags align
  [[ $(od -An -v -t x1 -N 4 "$f" | tr -d ' \n') == 7f454c46 ]] || return 1
  cls=$(le "$f" 4 1)
  [[ $(le "$f" 5 1) == 1 ]] || return 2           # little endian only
  E[$t,class]=$cls; E[$t,machine]=$(le "$f" 18 2)
  if (( cls == 1 )); then
    E[$t,entry]=$(le "$f" 24 4); phoff=$(le "$f" 28 4)
    E[$t,ehsize]=$(le "$f" 40 2); phes=$(le "$f" 42 2); phnum=$(le "$f" 44 2)
  elif (( cls == 2 )); then
    E[$t,entry]=$(le "$f" 24 8); phoff=$(le "$f" 32 8)
    E[$t,ehsize]=$(le "$f" 52 2); phes=$(le "$f" 54 2); phnum=$(le "$f" 56 2)
  else return 3; fi
  (( phnum > 0 && phnum < 64 )) || return 4
  E[$t,phnum]=$phnum; E[$t,hdrlen]=$(( phoff + phnum * phes ))
  local pref=-1 fallback=-1
  for (( i=0; i<phnum; i++ )); do
    b=$(( phoff + i * phes ))
    if (( cls == 1 )); then
      type=$(le "$f" $b 4); off=$(le "$f" $((b+4)) 4); vaddr=$(le "$f" $((b+8)) 4); paddr=$(le "$f" $((b+12)) 4)
      filesz=$(le "$f" $((b+16)) 4); memsz=$(le "$f" $((b+20)) 4); flags=$(le "$f" $((b+24)) 4); align=$(le "$f" $((b+28)) 4)
    else
      type=$(le "$f" $b 4); flags=$(le "$f" $((b+4)) 4); off=$(le "$f" $((b+8)) 8); vaddr=$(le "$f" $((b+16)) 8)
      paddr=$(le "$f" $((b+24)) 8); filesz=$(le "$f" $((b+32)) 8); memsz=$(le "$f" $((b+40)) 8); align=$(le "$f" $((b+48)) 8)
    fi
    E[$t,$i,type]=$type; E[$t,$i,off]=$off; E[$t,$i,vaddr]=$vaddr; E[$t,$i,paddr]=$paddr
    E[$t,$i,filesz]=$filesz; E[$t,$i,memsz]=$memsz; E[$t,$i,flags]=$flags; E[$t,$i,align]=$align
    if (( type == 0 && filesz > 0 )); then
      if (( ((flags >> 24) & 7) == 2 )); then pref=$i; elif (( fallback < 0 )); then fallback=$i; fi
    fi
  done
  if (( pref >= 0 )); then E[$t,hashidx]=$pref; else E[$t,hashidx]=$fallback; fi
  return 0
}

print_elf() { # tag
  local t=$1 i
  info "class=ELF$(( E[$t,class] == 1 ? 32 : 64 ))  machine=$(mname "${E[$t,machine]}")  entry=0x$(printf %x "${E[$t,entry]}")  phnum=${E[$t,phnum]}  hdr+phdrs=0x$(printf %x "${E[$t,hdrlen]}") bytes"
  for (( i=0; i<E[$t,phnum]; i++ )); do
    info "$(printf 'ph[%d] %-5s off=0x%-8x vaddr=0x%-9x filesz=0x%-8x memsz=0x%-8x flags=0x%-8x align=0x%x%s' \
      "$i" "$(ptname "${E[$t,$i,type]}")" "${E[$t,$i,off]}" "${E[$t,$i,vaddr]}" "${E[$t,$i,filesz]}" \
      "${E[$t,$i,memsz]}" "${E[$t,$i,flags]}" "${E[$t,$i,align]}" "$( [[ $i == "${E[$t,hashidx]}" ]] && echo '  <-- MBN hash/sig segment')")"
  done
}

# ---------- 2. MBN hash table ----------
check_hashes() { # tag file
  local t=$1 f=$2 hx i fs ty n alg d o miss
  hx=$(hexof "$W/$t.hseg")
  local -a nm=() of=() ln=() rq=()
  nm+=("ELF header + program headers"); of+=(0); ln+=("${E[$t,hdrlen]}"); rq+=(1)
  for (( i=0; i<E[$t,phnum]; i++ )); do
    [[ $i == "${E[$t,hashidx]}" ]] && continue
    fs=${E[$t,$i,filesz]}; (( fs > 0 )) || continue
    ty=${E[$t,$i,type]}
    nm+=("segment $i ($(ptname "$ty")) off=0x$(printf %x "${E[$t,$i,off]}") size=0x$(printf %x "$fs")")
    of+=("${E[$t,$i,off]}"); ln+=("$fs"); rq+=($(( ty == 1 )))
  done
  local -A out=() ms=() hs=()
  for alg in sha256 sha384; do
    miss=0; out[$alg]=""
    for n in "${!nm[@]}"; do
      d=$(region_hash "$alg" "$f" "${of[n]}" "${ln[n]}")
      if o=$(find_digest "$hx" "$d"); then
        out[$alg]+="           found    ${nm[n]}  (at hash-segment byte 0x$(printf %x "$o"))"$'\n'
        (( n == 0 )) && hs[$alg]=$o
      else
        out[$alg]+="           MISSING  ${nm[n]}"$'\n'
        (( rq[n] )) && miss=$(( miss + 1 ))
      fi
    done
    ms[$alg]=$miss
  done
  local best=sha384; (( ms[sha256] < ms[sha384] )) && best=sha256
  local hl=48; [[ $best == sha256 ]] && hl=32
  E[$t,htstart]=${hs[$best]:-0}; E[$t,htend]=$(( ${hs[$best]:-0} + ${E[$t,phnum]} * hl ))
  printf '%s' "${out[$best]}"
  if (( ms[$best] == 0 )); then
    pass "[$t] hash table verified with ${best^^} (all ELF header + LOAD segment digests present)"
    [[ $best == sha256 && ${ms[sha384]} -gt 0 ]] && info "(SHA-384 digests not present - expected, an image uses ONE hash algorithm)"
  else
    fail "[$t] hash table: ${ms[$best]} required digest(s) missing for both SHA-256 and SHA-384 -> payload differs from what was signed"
  fi
}

# ---------- 3. certificates ----------
carve_certs() { # tag
  local t=$1 seg=$W/$1.hseg d=$W/$1 o len tot segsz end=0 n=0 s i
  segsz=$(stat -c %s "$seg")
  while IFS= read -r o; do
    [[ -n $o ]] || continue
    (( o < end )) && continue
    (( o + 4 > segsz )) && continue
    len=$(be16 "$seg" $((o+2))); tot=$(( len + 4 ))
    (( o + tot > segsz )) && continue
    cut_bytes "$seg" "$o" "$tot" "$d/c$n.der"
    if openssl x509 -inform DER -in "$d/c$n.der" -noout 2>/dev/null; then
      C[$t,off,$n]=$o; C[$t,len,$n]=$tot; C[$t,file,$n]=$d/c$n.der
      openssl x509 -inform DER -in "$d/c$n.der" -out "$d/c$n.pem" 2>/dev/null
      C[$t,subj,$n]=$(openssl x509 -inform DER -in "$d/c$n.der" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject= *//')
      C[$t,iss,$n]=$(openssl x509 -inform DER -in "$d/c$n.der" -noout -issuer -nameopt RFC2253 2>/dev/null | sed 's/^issuer= *//')
      end=$(( o + tot )); n=$(( n + 1 ))
    fi
  done < <(grep -obUaP '\x30\x82' "$seg" 2>/dev/null | cut -d: -f1)
  C[$t,n]=$n; C[$t,root]=-1; C[$t,leaf]=-1
  for (( i=0; i<n; i++ )); do
    [[ ${C[$t,subj,$i]} == "${C[$t,iss,$i]}" ]] && C[$t,root]=$i
  done
  for (( i=0; i<n; i++ )); do
    [[ $i == "${C[$t,root]}" ]] && continue
    local isiss=0 j
    for (( j=0; j<n; j++ )); do
      [[ $j == "$i" ]] && continue
      [[ ${C[$t,iss,$j]} == "${C[$t,subj,$i]}" ]] && isiss=1
    done
    if (( isiss == 0 )); then C[$t,leaf]=$i; break; fi
  done
}

role_of() { local t=$1 i=$2; if [[ $i == "${C[$t,root]}" ]]; then echo "Root CA"; elif [[ $i == "${C[$t,leaf]}" ]]; then echo "Attestation (leaf)"; else echo "Intermediate CA"; fi; }

show_certs() { # tag
  local t=$1 i
  for (( i=0; i<C[$t,n]; i++ )); do
    info "--- cert #$i: $(role_of "$t" "$i")  | segment offset 0x$(printf %x "${C[$t,off,$i]}"), ${C[$t,len,$i]} bytes"
    openssl x509 -inform DER -in "${C[$t,file,$i]}" -noout -subject -issuer -serial -dates -nameopt multiline 2>/dev/null | sed 's/^/             /'
    openssl x509 -inform DER -in "${C[$t,file,$i]}" -noout -text 2>/dev/null | grep -m2 -E 'Signature Algorithm|Public-Key' | sed 's/^ */             /'
  done
}

verify_chain() { # tag
  local t=$1 d=$W/$1 i out
  local r=${C[$t,root]} l=${C[$t,leaf]}
  if (( C[$t,n] < 2 )); then fail "[$t] fewer than 2 certificates found (${C[$t,n]})"; return; fi
  if [[ $r == -1 ]]; then fail "[$t] no self-signed Root CA found in the image"; return; fi
  if [[ $l == -1 ]]; then fail "[$t] could not determine the leaf attestation certificate"; return; fi
  : > "$d/untrusted.pem"
  for (( i=0; i<C[$t,n]; i++ )); do
    [[ $i == "$r" || $i == "$l" ]] && continue
    cat "$d/c$i.pem" >> "$d/untrusted.pem"
  done
  local -a ut=(); [[ -s $d/untrusted.pem ]] && ut=(-untrusted "$d/untrusted.pem")
  if out=$(openssl verify -no_check_time -purpose any -auth_level 0 -CAfile "$d/c$r.pem" "${ut[@]}" "$d/c$l.pem" 2>&1); then
    pass "[$t] certificate chain validates: leaf -> $(( C[$t,n] - 2 )) intermediate(s) -> Root CA"
  elif out=$(openssl verify -no_check_time -purpose any -auth_level 0 -ignore_critical -CAfile "$d/c$r.pem" "${ut[@]}" "$d/c$l.pem" 2>&1); then
    pass "[$t] certificate chain validates (signatures OK; needed -ignore_critical for odd Qualcomm cert extensions)"
  else
    fail "[$t] certificate chain does NOT validate"; info "$out"
  fi
  # signature-algorithm note
  info "(expiry is ignored on purpose: Qualcomm/OEM secure-boot certs are not time-checked by the boot ROM)"
}

# ---------- 5. MBN signature ----------
attempt() { # data sig  (uses $PUB)
  local data=$1 sig=$2 md dl salt
  for md in sha384 sha256; do
    dl=32; [[ $md == sha384 ]] && dl=48
    if openssl dgst -"$md" -verify "$PUB" -signature "$sig" "$data" >/dev/null 2>&1; then
      MATCH="RSA PKCS#1 v1.5 + ${md^^}"; return 0; fi
    for salt in -1 "$dl" -2; do
      if openssl dgst -"$md" -verify "$PUB" -signature "$sig" -sigopt rsa_padding_mode:pss \
           -sigopt rsa_pss_saltlen:"$salt" "$data" >/dev/null 2>&1; then
        MATCH="RSA-PSS + ${md^^} (saltlen $salt)"; return 0; fi
    done
  done
  return 1
}

verify_sig_rsa() { # tag
  local t=$1 seg=$W/$1.hseg d=$W/$1 segsz l=${C[$1,leaf]} first
  segsz=$(stat -c %s "$seg")
  if [[ $l == -1 || ${C[$t,n]} -lt 1 ]]; then fail "[$t] no leaf certificate -> cannot verify MBN signature"; return; fi
  PUB=$d/pub.pem
  openssl x509 -inform DER -in "${C[$t,file,$l]}" -noout -pubkey > "$PUB" 2>/dev/null || { fail "[$t] cannot extract leaf public key"; return; }
  local bits ksz
  bits=$(openssl x509 -inform DER -in "${C[$t,file,$l]}" -noout -text 2>/dev/null | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n1)
  ksz=$(( ${bits:-2048} / 8 ))
  info "[$t] leaf public key: ${bits:-?} bit -> expecting ${ksz}-byte signature"
  first=${C[$t,off,0]}

  # header fields (MBN v3-style layout, used only as hints; layout is also brute-forced)
  local dest code_size sigptr rel
  dest=$(le "$seg" 12 4); code_size=$(le "$seg" 20 4); sigptr=$(le "$seg" 24 4)
  rel=$(( sigptr - dest ))

  # zero padding between signature and first certificate?
  local hh stripped pad
  hh=$(hexof "$seg" | cut -c1-$(( first * 2 )))
  stripped=${hh%%*(00)}; pad=$(( (${#hh} - ${#stripped}) / 2 ))

  local -a SC=(); local -A seen=(); local n s key
  for n in "$ksz" 256 384 512; do
    for s in $(( first - n )) $(( first - pad - n )) "$rel"; do
      key="$s:$n"; [[ -n ${seen[$key]:-} ]] && continue
      seen[$key]=1; (( s >= 0 && s + n <= segsz )) && SC+=("$key")
    done
  done

  local stage sc sstart slen e st starts tried
  local -A done_=()
  for stage in 1 2; do
    if (( stage == 1 )); then starts=(0 40); else
      info "[$t] quick layouts failed, trying extended offset search (can take a minute)..."
      starts=($(seq 0 4 256)); fi
    for sc in "${SC[@]}"; do
      sstart=${sc%%:*}; slen=${sc##*:}
      (( stage == 2 && slen != ksz )) && continue
      cut_bytes "$seg" "$sstart" "$slen" "$d/sig.bin"
      for e in "$sstart" $(( 40 + code_size )); do
        (( e > segsz )) && continue
        for st in "${starts[@]}"; do
          (( e > st )) || continue
          key="$sstart:$slen:$st:$e"; [[ -n ${done_[$key]:-} ]] && continue
          done_[$key]=1
          cut_bytes "$seg" "$st" $(( e - st )) "$d/data.bin"
          if attempt "$d/data.bin" "$d/sig.bin"; then
            pass "[$t] MBN signature VERIFIED: $MATCH"
            info "signature @ hash-seg 0x$(printf %x "$sstart") (${slen} bytes), signed data = hash-seg [0x$(printf %x "$st") .. 0x$(printf %x "$e"))"
            return 0
          fi
        done
      done
    done
  done
  fail "[$t] no valid RSA signature found over any tested layout/hash/padding combination"
}


raw2der() { # rawfile outfile workdir : raw r||s -> DER ECDSA-Sig-Value
  local hx n r sv
  n=$(( $(stat -c %s "$1") / 2 )); hx=$(hexof "$1"); r=${hx:0:$(( n*2 ))}; sv=${hx:$(( n*2 ))}
  printf 'asn1=SEQUENCE:seq\n[seq]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$r" "$sv" > "$3/ec.cnf"
  openssl asn1parse -genconf "$3/ec.cnf" -noout -out "$2" >/dev/null 2>&1 && [[ -s $2 ]]
}

verify_sig() { # dispatcher by leaf key type
  local t=$1 l=${C[$1,leaf]}
  if [[ $l == -1 || ${C[$t,n]} -lt 1 ]]; then fail "[$t] no leaf certificate -> cannot verify MBN signature"; return; fi
  if openssl x509 -inform DER -in "${C[$t,file,$l]}" -noout -text 2>/dev/null | grep -q 'id-ecPublicKey'; then
    verify_sig_ec "$t"; else verify_sig_rsa "$t"; fi
}

verify_sig_ec() { # tag
  local t=$1 seg=$W/$1.hseg d=$W/$1 l=${C[$1,leaf]} first tstart tend bits cs
  first=${C[$t,off,0]}; tstart=${E[$t,htstart]:-0}; tend=${E[$t,htend]:-0}
  PUB=$d/pub.pem
  openssl x509 -inform DER -in "${C[$t,file,$l]}" -noout -pubkey > "$PUB" 2>/dev/null || { fail "[$t] cannot extract leaf public key"; return; }
  bits=$(openssl x509 -inform DER -in "${C[$t,file,$l]}" -noout -text 2>/dev/null | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n1)
  cs=$(( (${bits:-384} + 7) / 8 ))
  if ! (( tend > 0 && tend < first )); then fail "[$t] hash table location unknown or not before the certificates"; return; fi
  info "[$t] leaf key: ECDSA ${bits:-?}-bit; signature region = hash-seg [0x$(printf %x "$tend") .. 0x$(printf %x "$first")), hash table = [0x$(printf %x "$tstart") .. 0x$(printf %x "$tend"))"
  local -a SC=(); local p b l2
  for (( p=tend; p+2 <= first && p < tend+1024; p++ )); do
    b=$(le "$seg" "$p" 1)
    if (( b == 48 )); then
      l2=$(le "$seg" $(( p+1 )) 1)
      (( l2 < 128 && l2 >= 2*cs-4 && l2 <= 2*cs+8 && p+2+l2 <= first )) && SC+=("$p:$(( 2+l2 )):der")
    fi
    (( p + 2*cs <= first )) && SC+=("$p:$(( 2*cs )):raw")
  done
  local stage starts sc sstart slen kind e st md key
  local -A done_=()
  for stage in 1 2; do
    if (( stage == 1 )); then starts=(0 "$tstart"); else
      info "[$t] quick layouts failed, trying extended start-offset search..."; starts=($(seq 0 4 "$tstart")); fi
    for sc in "${SC[@]}"; do
      IFS=: read -r sstart slen kind <<< "$sc"
      cut_bytes "$seg" "$sstart" "$slen" "$d/sig.raw"
      if [[ $kind == raw ]]; then raw2der "$d/sig.raw" "$d/sig.bin" "$d" || continue; else cp "$d/sig.raw" "$d/sig.bin"; fi
      for e in "$tend" "$sstart"; do
        for st in "${starts[@]}"; do
          (( e > st )) || continue
          key="$sstart:$slen:$kind:$st:$e"; [[ -n ${done_[$key]:-} ]] && continue; done_[$key]=1
          cut_bytes "$seg" "$st" $(( e - st )) "$d/data.bin"
          for md in sha384 sha256; do
            if openssl dgst -"$md" -verify "$PUB" -signature "$d/sig.bin" "$d/data.bin" >/dev/null 2>&1; then
              pass "[$t] MBN signature VERIFIED: ECDSA + ${md^^} (${kind} signature)"
              info "signature @ hash-seg 0x$(printf %x "$sstart") (${slen} bytes), signed data = hash-seg [0x$(printf %x "$st") .. 0x$(printf %x "$e"))"
              return 0
            fi
          done
        done
      done
    done
  done
  fail "[$t] no valid ECDSA signature found over any tested layout/hash combination"
}

# ---------- 6. metadata ----------
show_meta() { # tag file
  local t=$1 f=$2 seg=$W/$1.hseg i names=(image_id header_vsn image_src image_dest_ptr image_size code_size signature_ptr signature_size cert_chain_ptr cert_chain_size)
  info "--- [$t] first 40 bytes of the MBN header, read as classic v3 layout (v5/v6/v7 layouts differ; treat as hints):"
  for i in "${!names[@]}"; do
    info "$(printf '  %-16s = 0x%08x' "${names[i]}" "$(le "$seg" $(( i * 4 )) 4)")"
  done
  info "--- [$t] ASCII strings in the first 512 bytes of the hash segment:"
  head -c 512 "$seg" | strings -a -n 6 | sed 's/^/             /'
  info "--- [$t] UTF-16LE strings in the first 512 bytes:"
  head -c 512 "$seg" | strings -a -e l -n 6 | sed 's/^/             /'
  if [[ ${C[$t,leaf]} != -1 ]]; then
    info "--- [$t] leaf cert subject fields (HW_ID / OEM_ID / MODEL_ID / SW_ID / DEBUG / ...):"
    leaf_fields "$t" | sed 's/^/             /'
  fi
  info "--- [$t] version/rollback-looking strings in the whole image:"
  strings -a -n 8 "$f" | grep -iE 'anti|rollback|xiaomi|onyx|version|BOOT\.|LA\.UM|UEFI' | sort -u | head -n 25 | sed 's/^/             /'
}

leaf_fields() { # tag
  local t=$1 l=${C[$1,leaf]}
  [[ $l == -1 ]] && return
  printf '%s\n' "${C[$t,subj,$l]}" | tr ',' '\n' | grep -E '^OU=[0-9]+ '
}

# ======================= main =======================
echo "${B}ABL verification${N}"
echo "  target: $TARGET"
echo "  stock : $STOCK"

section "1. ELF / program header parsing"
declare -A SRC=([target]=$TARGET [stock]=$STOCK)
for t in target stock; do
  if ! parse_elf "${SRC[$t]}" "$t"; then
    fail "[$t] not a parseable little-endian ELF (bad magic / header)"; continue
  fi
  info "[$t]"; print_elf "$t"
  if (( E[$t,hashidx] >= 0 )); then
    i=${E[$t,hashidx]}
    cut_bytes "${SRC[$t]}" "${E[$t,$i,off]}" "${E[$t,$i,filesz]}" "$W/$t.hseg"
    pass "[$t] located MBN hash/signature segment: ph[$i] off=0x$(printf %x "${E[$t,$i,off]}") size=0x$(printf %x "${E[$t,$i,filesz]}")"
  else
    fail "[$t] no NULL-type MBN hash/signature segment found"
  fi
done
if [[ -n ${E[target,class]:-} && -n ${E[stock,class]:-} ]]; then
  echo "  readelf cross-check (target):"; readelf -hW "$TARGET" 2>&1 | grep -E 'Class|Machine|Entry' | sed 's/^/         /'
  [[ ${E[target,class]} == "${E[stock,class]}" ]] && pass "ELF class matches" || fail "ELF class differs (target ${E[target,class]} vs stock ${E[stock,class]})"
  [[ ${E[target,machine]} == "${E[stock,machine]}" ]] && pass "machine type matches ($(mname "${E[target,machine]}"))" || fail "machine type differs"
  [[ ${E[target,entry]} == "${E[stock,entry]}" ]] && pass "entry point matches (0x$(printf %x "${E[target,entry]}"))" || warn "entry point differs: target 0x$(printf %x "${E[target,entry]}") vs stock 0x$(printf %x "${E[stock,entry]}")"
  if [[ ${E[target,phnum]} == "${E[stock,phnum]}" ]]; then
    pass "program header count matches (${E[target,phnum]})"
    for (( i=0; i<E[target,phnum]; i++ )); do
      for k in type vaddr align flags; do
        [[ ${E[target,$i,$k]} == "${E[stock,$i,$k]}" ]] || warn "ph[$i] $k differs: target 0x$(printf %x "${E[target,$i,$k]}") vs stock 0x$(printf %x "${E[stock,$i,$k]}")"
      done
    done
  else
    warn "program header count differs: target ${E[target,phnum]} vs stock ${E[stock,phnum]}"
  fi
fi

# stop early if we cannot continue
for t in target stock; do
  [[ -s $W/$t.hseg ]] || { section "ABORT"; fail "[$t] no hash segment to analyse - cannot continue"; FATAL=1; }
done
if [[ -z ${FATAL:-} ]]; then

  section "2. MBN hash table (target, then stock as a script sanity check)"
  check_hashes target "$TARGET"
  check_hashes stock  "$STOCK"
  if [[ -n ${E[target,htend]:-} && -n ${E[stock,htend]:-} ]]; then
    tt=$(hexof "$W/target.hseg" | cut -c $(( 2*E[target,htstart]+1 ))-$(( 2*E[target,htend] )))
    ts=$(hexof "$W/stock.hseg"  | cut -c $(( 2*E[stock,htstart]+1 ))-$(( 2*E[stock,htend] )))
    if [[ -n $tt && $tt == "$ts" ]]; then
      warn "target's hash table is IDENTICAL to your stock abl -> same code payload; flashing it changes nothing"
    else
      info "target hash table differs from stock (different build/version, as expected for an update)"
    fi
  fi
  if cmp -s -n "$(stat -c %s "$TARGET")" "$TARGET" "$STOCK"; then
    warn "target file is byte-identical to the start of your stock dump"
  fi

  section "3. X.509 chain extraction and validation"
  for t in target stock; do carve_certs "$t"; done
  echo "  target certificates (${C[target,n]}):"; show_certs target
  echo "  stock certificates (${C[stock,n]}):";   show_certs stock
  verify_chain target
  verify_chain stock

  section "4. OEM_PK_HASH (Root CA comparison)"
  tr_=${C[target,root]}; sr_=${C[stock,root]}
  if [[ $tr_ == -1 || $sr_ == -1 ]]; then
    fail "Root CA missing in one of the images - cannot compare"
  else
    for alg in sha256 sha384; do
      a=$("${alg}sum" "${C[target,file,$tr_]}" | cut -d' ' -f1)
      b=$("${alg}sum" "${C[stock,file,$sr_]}"  | cut -d' ' -f1)
      info "$alg target root: $a"; info "$alg stock  root: $b"
    done
    if cmp -s "${C[target,file,$tr_]}" "${C[stock,file,$sr_]}"; then
      pass "Root CA is byte-identical to your stock Root CA -> same root of trust as your fuses"
    else
      fail "Root CA DIFFERS from your stock Root CA -> will NOT match your chip's OEM_PK_HASH"
    fi
  fi

  section "5. MBN signature (ECDSA or RSA)"
  verify_sig target
  verify_sig stock

  section "6. Metadata / device binding"
  show_meta target "$TARGET"
  show_meta stock  "$STOCK"
  echo "  Leaf-certificate field comparison (target vs stock):"
  leaf_fields target | sort > "$W/lt.txt"; leaf_fields stock | sort > "$W/ls.txt"
  if [[ ! -s $W/lt.txt || ! -s $W/ls.txt ]]; then
    warn "no OU=.. secure-boot fields found in a leaf subject; cannot compare HW_ID/OEM_ID/MODEL_ID"
  else
    diffs=$(diff "$W/ls.txt" "$W/lt.txt" || true)
    if [[ -z $diffs ]]; then
      pass "all leaf secure-boot fields identical to stock (HW_ID/OEM_ID/MODEL_ID/SW_ID/DEBUG...)"
    else
      while IFS= read -r line; do
        [[ $line == [\<\>]* ]] || continue
        if [[ $line =~ (HW_ID|OEM_ID|MODEL_ID)$ ]]; then fail "device-binding field differs: ${line:0:1} ${line:2}"; else warn "field differs: ${line:0:1} ${line:2}   ('<' stock, '>' target)"; fi
      done <<< "$diffs"
    fi
  fi
  if grep -qE 'DEBUG' "$W/lt.txt" 2>/dev/null; then
    dbg=$(grep -E 'DEBUG' "$W/lt.txt" | head -n1); info "target leaf debug policy: $dbg"
  fi
  warn "Anti-rollback is NOT auto-checked: compare 'fastboot getvar anti' with the rollback index of the firmware package this abl comes from"
fi

# ---------- verdict ----------
section "SUMMARY"
printf '  PASS: %d   WARN: %d   FAIL: %d\n' "$PASS_N" "$WARN_N" "$FAIL_N"
if (( FAIL_N == 0 )); then
  echo "  ${G}${B}VERDICT: all cryptographic checks passed.${N}"
  echo "  The image is intact, signed by the same Root CA as your stock abl and matches its device fields."
  echo "  This does not check anti-rollback, so verify that separately. Back up abl_a AND abl_b first."
else
  echo "  ${R}${B}VERDICT: DO NOT FLASH. Failed checks:${N}"
  for m in "${FAILS[@]}"; do echo "    - $m"; done
fi
(( FAIL_N == 0 ))
exit $?
