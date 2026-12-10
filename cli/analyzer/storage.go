package analyzer

import (
	"fmt"
	"go/ast"
	"strings"
)

// FormatGNOT formats ugnot as a decimal GNOT string without floating-point drift.
func FormatGNOT(ugnot int64) string {
	sign := ""
	if ugnot < 0 {
		sign = "-"
		ugnot = -ugnot
	}
	whole := ugnot / 1_000_000
	frac := ugnot % 1_000_000
	if frac == 0 {
		return fmt.Sprintf("%s%d GNOT", sign, whole)
	}
	fracStr := strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
	return fmt.Sprintf("%s%d.%s GNOT", sign, whole, fracStr)
}

// EstimateStorage computes Onyx storage deposit costs (100 ugnot/byte) from source bytes and AST structures.
func EstimateStorage(sourceBytes int64, files []*ast.File) StorageEstimate {
	est := StorageEstimate{
		SourceBytes:          sourceBytes,
		DeployDepositUgnot:   sourceBytes * OnyxStoragePriceUgnotPerByte,
		DeployDepositGNOT:    FormatGNOT(sourceBytes * OnyxStoragePriceUgnotPerByte),
		DepositRateUgnotPerB: OnyxStoragePriceUgnotPerByte,
	}

	var structFieldBytes int64
	var structCount int64

	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.ValueSpec:
					if typeExprIsAVLTree(s.Type) {
						est.AVLTreeCount += max(1, len(s.Names))
					} else if typeExprIsMapOrSlice(s.Type) {
						est.PackageMapSliceCount += max(1, len(s.Names))
					}
					for _, val := range s.Values {
						if exprIsAVLTreeInit(val) {
							est.AVLTreeCount++
						} else if exprIsMapOrSliceInit(val) {
							est.PackageMapSliceCount++
						}
					}
				case *ast.TypeSpec:
					st, ok := s.Type.(*ast.StructType)
					if !ok || st.Fields == nil {
						continue
					}
					structCount++
					var sb int64 = 64 // base object header in Gno realm store
					for _, field := range st.Fields.List {
						n := max(1, len(field.Names))
						ts := exprString(field.Type)
						switch {
						case ts == "string":
							sb += int64(n) * 96
							est.UnboundedStringFields += n
						case strings.HasPrefix(ts, "[]"):
							sb += int64(n) * 128
						case ts == "address":
							sb += int64(n) * 44
						case strings.Contains(ts, "Time"):
							sb += int64(n) * 32
						default:
							sb += int64(n) * 16
						}
					}
					structFieldBytes += sb
				}
			}
		}
	}

	if est.AVLTreeCount > 0 || est.PackageMapSliceCount > 0 {
		perRecord := int64(256) // AVL node key/pointers/metadata baseline
		if structCount > 0 {
			perRecord += structFieldBytes / structCount
		} else {
			perRecord += 128
		}
		est.EstBytesPerEntry = perRecord
		est.EstUgnotPerEntry = perRecord * OnyxStoragePriceUgnotPerByte
	}

	return est
}

func typeExprIsAVLTree(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	s := exprString(expr)
	return strings.Contains(s, "avl.Tree") || strings.Contains(s, "avl.Node")
}

func exprIsAVLTreeInit(expr ast.Expr) bool {
	s := exprString(expr)
	return strings.Contains(s, "avl.NewTree") || strings.Contains(s, "avl.Tree")
}

func typeExprIsMapOrSlice(expr ast.Expr) bool {
	switch expr.(type) {
	case *ast.MapType, *ast.ArrayType:
		return true
	}
	return false
}

func exprIsMapOrSliceInit(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return typeExprIsMapOrSlice(e.Type)
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) > 0 {
			return typeExprIsMapOrSlice(e.Args[0])
		}
	}
	return false
}
