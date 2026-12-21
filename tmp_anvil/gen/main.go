package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Cubic is the classic gnark example circuit: x^3 + x + 5 == y, y public.
type Cubic struct {
	X frontend.Variable `gnark:"x"`
	Y frontend.Variable `gnark:",public"`
}

func (c *Cubic) Define(api frontend.API) error {
	x3 := api.Mul(c.X, c.X, c.X)
	api.AssertIsEqual(c.Y, api.Add(x3, c.X, 5))
	return nil
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func writeHex(path string, b []byte) {
	check(os.WriteFile(path, []byte(hex.EncodeToString(b)), 0o644))
}

func main() {
	outDir := os.Args[1]
	check(os.MkdirAll(outDir, 0o755))

	ccs, err := frontend.Compile(bls12381fr.Modulus(), r1cs.NewBuilder, &Cubic{})
	check(err)
	fmt.Printf("constraints: %d\n", ccs.GetNbConstraints())

	pk, vk, err := groth16.Setup(ccs)
	check(err)

	w, err := frontend.NewWitness(&Cubic{X: 3, Y: 35}, bls12381fr.Modulus())
	check(err)
	pubW, err := w.Public()
	check(err)

	proof, err := groth16.Prove(ccs, pk, w)
	check(err)
	check(groth16.Verify(proof, vk, pubW))
	fmt.Println("go-verify valid proof:            OK")

	// export the verifier contract from the current (fixed) template
	f, err := os.Create(filepath.Join(outDir, "verifier_fixed.sol"))
	check(err)
	check(vk.ExportSolidity(f))
	check(f.Close())

	// solidity proof bytes (Ar 96 || Bs 192 || Krs 96 = 384 bytes)
	pb := proof.(interface{ MarshalSolidity() []byte }).MarshalSolidity()
	writeHex(filepath.Join(outDir, "proof.hex"), pb)

	// tampered proof: flip last byte of Krs
	bad := append([]byte(nil), pb...)
	bad[len(bad)-1] ^= 0xff
	writeHex(filepath.Join(outDir, "proof_bad.hex"), bad)
	fmt.Printf("proof: %d bytes (tampered: last byte ^= 0xff)\n", len(pb))

	// try to re-verify the tampered proof in Go
	var badProof groth16.Proof = groth16.NewProof(ecc.BLS12_381)
	if rp, ok := badProof.(interface {
		ReadRawFrom(r io.Reader) (int64, error)
	}); ok {
		if _, err := rp.ReadRawFrom(bytes.NewReader(bad)); err != nil {
			fmt.Println("go-verify tampered proof:          deserialization rejected:", err)
		} else if err := groth16.Verify(badProof, vk, pubW); err != nil {
			fmt.Println("go-verify tampered proof:          REJECTED:", err)
		} else {
			fmt.Println("go-verify tampered proof:          PASSED (BUG!)")
		}
	}

	// valid proof + wrong public input (36 instead of 35)
	wrongW, err := frontend.NewWitness(&Cubic{X: 3, Y: 36}, bls12381fr.Modulus())
	check(err)
	wrongPub, err := wrongW.Public()
	check(err)
	if err := groth16.Verify(proof, vk, wrongPub); err != nil {
		fmt.Println("go-verify valid proof, wrong pub:  REJECTED:", err)
	} else {
		fmt.Println("go-verify valid proof, wrong pub:  PASSED (BUG!)")
	}

	// dump public witness (32-byte big-endian each) + decimals
	vec := pubW.Vector().(bls12381fr.Vector)
	var hexParts []string
	var decs []string
	for i := range vec {
		b := vec[i].Bytes()
		hexParts = append(hexParts, hex.EncodeToString(b[:]))
		decs = append(decs, new(big.Int).SetBytes(b[:]).String())
	}
	check(os.WriteFile(filepath.Join(outDir, "pub.hex"), []byte(strings.Join(hexParts, "")), 0o644))
	check(os.WriteFile(filepath.Join(outDir, "pub.txt"), []byte(strings.Join(decs, ",")), 0o644))
	fmt.Println("public witness:", strings.Join(decs, ", "))
}
