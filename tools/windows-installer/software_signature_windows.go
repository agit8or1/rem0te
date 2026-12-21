//go:build windows

package main

// The Authenticode check for curated applications (0.255, §257): the
// Windows side of internal/action.SignatureVerifier. The decision — whether
// the installer may run — is internal/action.PublisherDecision, tested on
// Linux; this file only asks Windows two questions about one file:
//
//  1. WinVerifyTrust with WINTRUST_ACTION_GENERIC_VERIFY_V2, no UI, the
//     whole chain checked for revocation: is the file unmodified, signed by a
//     certificate valid for code signing, chaining to a trusted root and not
//     revoked? A revocation server that cannot be reached is an answer other
//     than "valid", so the install is refused rather than trusted blind.
//  2. The primary signer: CryptQueryObject over the embedded PKCS#7, its
//     first signer's issuer and serial number (CMSG_SIGNER_INFO_PARAM), that
//     certificate in the message's store, and its simple display name
//     (CertGetNameString, CERT_NAME_SIMPLE_DISPLAY_TYPE) — the name Windows
//     shows as "Verified publisher".
//
// NOT VALIDATED: this has been compiled (GOOS=windows go build and go vet)
// but has never run on a real Windows computer. The roadmap item
// sw.third-party-catalog-windows-validation tracks running it there.

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type winSignatures struct{}

var (
	modCrypt32           = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = modCrypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = modCrypt32.NewProc("CryptMsgClose")
)

const (
	cmsgSignerInfoParam = 6 // CMSG_SIGNER_INFO_PARAM
	maxSignerInfo       = 1 << 20
)

// cmsgSignerInfo: the leading fields of CMSG_SIGNER_INFO (wincrypt.h).
type cmsgSignerInfo struct {
	Version      uint32
	Issuer       windows.CertNameBlob
	SerialNumber windows.CryptIntegerBlob
}

func (winSignatures) Verify(path string) (action.Signature, error) {
	status, err := trustStatus(path)
	if err != nil {
		return action.Signature{}, err
	}
	if status == "not_signed" {
		return action.Signature{Status: status}, nil
	}
	signer, err := signerName(path)
	if err != nil {
		// A file Windows judged signed whose signer cannot be read: the
		// decision refuses an empty signer.
		return action.Signature{Status: status}, nil
	}
	return action.Signature{Status: status, Signer: signer}, nil
}

// trustStatus maps WinVerifyTrust's answer to the four statuses.
func trustStatus(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	file := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr == nil {
		return "valid", nil
	}
	var en syscall.Errno
	if !errors.As(verr, &en) {
		return "", verr
	}
	switch uint32(en) {
	case uint32(windows.TRUST_E_NOSIGNATURE), uint32(windows.TRUST_E_SUBJECT_FORM_UNKNOWN), uint32(windows.TRUST_E_PROVIDER_UNKNOWN):
		return "not_signed", nil
	case uint32(windows.TRUST_E_BAD_DIGEST):
		return "invalid", nil
	default:
		// Expired, revoked, untrusted root, wrong purpose, explicit
		// distrust, a revocation check that could not be made, ...
		return "untrusted", nil
	}
}

// signerName: the primary signer certificate's simple display name.
func signerName(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var enc, content, format uint32
	var store windows.Handle
	var msg windows.Handle
	if err := windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(p), windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
		windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &content, &format, &store, &msg, nil); err != nil {
		return "", err
	}
	defer windows.CertCloseStore(store, 0)
	defer procCryptMsgClose.Call(uintptr(msg))
	var size uint32
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return "", e
	}
	if size < uint32(unsafe.Sizeof(cmsgSignerInfo{})) || size > maxSignerInfo {
		return "", errors.New("signer info of an unexpected size")
	}
	buf := make([]byte, size)
	if r, _, e := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return "", e
	}
	si := (*cmsgSignerInfo)(unsafe.Pointer(&buf[0]))
	ci := windows.CertInfo{Issuer: si.Issuer, SerialNumber: si.SerialNumber}
	cert, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0, windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(&ci), nil)
	if err != nil {
		return "", err
	}
	defer windows.CertFreeCertificateContext(cert)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, nil, 0)
	if n <= 1 || n > 1024 {
		return "", errors.New("the signer certificate has no display name")
	}
	name := make([]uint16, n)
	windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], n)
	return windows.UTF16ToString(name), nil
}
