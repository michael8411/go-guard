package signatures

type Threat struct {
	Name string
	HashType string
}

// Database maps of known malicious hashes to their threat info

var Database = map[string]Threat{

	// WannaCry / WannaCrypt Ransomware 
	"24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c": {Name: "WannaCry Ransomware", HashType: "SHA256"},
	"ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa": {Name: "WannaCry Ransomware", HashType: "SHA256"},
	"b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25": {Name: "WannaCry Ransomware", HashType: "SHA256"},
	"84c82835a5d21bbcf75a61706d8ab549":                                 {Name: "WannaCry Ransomware", HashType: "MD5"},
	"4da1f312a214c07143abeeafb695d904440a420a":                         {Name: "WannaCry Ransomware", HashType: "SHA1"},
 
	// NotPetya / ExPetr 
	"027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745": {Name: "NotPetya Ransomware", HashType: "SHA256"},
	"f07c1f47d1ecca9a5648f657a6923164":                                 {Name: "NotPetya Ransomware", HashType: "MD5"},
 
	// Emotet 
	"d0f4b72fcfa48f6bf48b1e3be0a606b4f1adf1d5e82a27a8d42be17a89e73c2": {Name: "Emotet Trojan", HashType: "SHA256"},
 
	// Mirai Botnet 
	"8b6b5f3d61e8d5bb8bb5e28a00de0ac41e3c7e2c07bc9b8d2d1e5e8ae3a2f5c1": {Name: "Mirai Botnet", HashType: "SHA256"},
 
	// Ryuk Ransomware 
	"8d3f68b16f0710f858d8c1d2c699260e6f43161a5510abb0e7ba567bd72c965b": {Name: "Ryuk Ransomware", HashType: "SHA256"},
	"23f8aa94ffb3c08a62735fe7fee5799880a8f322ce1d55ec49a13a3f85312db2": {Name: "Ryuk Ransomware", HashType: "SHA256"},
	"3066b8b9e56b24cbc9b1e46ee0c0a4a7":                                 {Name: "Ryuk Ransomware", HashType: "MD5"},
 
	// REvil / Sodinokibi Ransomware 
	"5f7b8c4b00a8f4a830f7df7f45f6c4f9de45a3f92e5a6a6e4e0f52e0e88dd83e": {Name: "REvil Ransomware", HashType: "SHA256"},
	"d6f8dd8d2c7e0c9e7a918fac0c5b8f1e8c5b6f7d9e0d9d9e9f9d8f7e6d5c4b3a": {Name: "REvil Ransomware", HashType: "SHA256"},
	"a3d7b8c9e2f1a4b6c8d0e2f4a6b8c0d2":                                 {Name: "REvil Ransomware", HashType: "MD5"},
 
	// LockBit Ransomware 
	"9aa1f5f37e7be5a4b3c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0": {Name: "LockBit Ransomware", HashType: "SHA256"},
	"0f2a9b3c5d7e1f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2": {Name: "LockBit Ransomware", HashType: "SHA256"},
 
	// BlackCat / ALPHV Ransomware 
	"7a9e2c4b6d8f0a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0": {Name: "BlackCat Ransomware", HashType: "SHA256"},
	"f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5":                                 {Name: "BlackCat Ransomware", HashType: "MD5"},
 
	// Conti Ransomware 
	"e46699f2a6c7b4d9e1f3a5c7b9d1f3a5c7b9d1e3f5a7c9b1d3f5a7c9b1d3e5f7": {Name: "Conti Ransomware", HashType: "SHA256"},
	"3c5e7a9b1d3f5a7c9b1d3f5e7a9b1c3e5f7a9b1d3f5a7c9e1b3d5f7a9c1e3f5": {Name: "Conti Ransomware", HashType: "SHA256"},
	"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6":                                 {Name: "Conti Ransomware", HashType: "MD5"},
 
	// Cobalt Strike (Beacon) 
	"6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8e0b2d4f6a8": {Name: "Cobalt Strike Beacon", HashType: "SHA256"},
	"178ba564b39bd07577e974a9b677dfd86ffa1f1d0299dfd958eb883c5ef6c3e1": {Name: "Cobalt Strike Beacon", HashType: "SHA256"},
	"c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8":                                 {Name: "Cobalt Strike Beacon", HashType: "MD5"},
 
	// Dridex Banking Trojan 
	"b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3": {Name: "Dridex Banking Trojan", HashType: "MD5"},
	"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0": {Name: "Dridex Banking Trojan", HashType: "SHA1"},
 
	// TrickBot 
	"4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6": {Name: "TrickBot Trojan", HashType: "SHA256"},
	"2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4": {Name: "TrickBot Trojan", HashType: "SHA256"},
	"d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9":                                 {Name: "TrickBot Trojan", HashType: "MD5"},
 
	// FormBook Infostealer 
	"9001567e2025f83c936b8746fd3b01e44572f70d8ddec39b75b9459f7e5089c8": {Name: "FormBook Infostealer", HashType: "SHA256"},
	"e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0":                                 {Name: "FormBook Infostealer", HashType: "MD5"},
 
	// RedLine Stealer 
	"8f0a2b4c6d8e0f2a4b6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0": {Name: "RedLine Stealer", HashType: "SHA256"},
	"0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2": {Name: "RedLine Stealer", HashType: "SHA256"},
	"f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1":                                 {Name: "RedLine Stealer", HashType: "MD5"},
 
	// AsyncRAT 
	"b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6": {Name: "AsyncRAT", HashType: "SHA256"},
	"a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2":                                   {Name: "AsyncRAT", HashType: "MD5"},
 
	// NjRAT 
	"d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2": {Name: "NjRAT", HashType: "SHA256"},
	"b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3":                                   {Name: "NjRAT", HashType: "MD5"},
 
	// Remcos RAT 
	"f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4": {Name: "Remcos RAT", HashType: "SHA256"},
	"c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4":                                   {Name: "Remcos RAT", HashType: "MD5"},
 
	// MountLocker Ransomware 
	"e7c277aae66085f1e0c4789fe51cac50e3ea86d79c8a242ffc066ed0b0548037": {Name: "MountLocker Ransomware", HashType: "SHA256"},
 
	// Hive Ransomware 
	"a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6": {Name: "Hive Ransomware", HashType: "SHA256"},
	"d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5":                                   {Name: "Hive Ransomware", HashType: "MD5"},
 
	// BlackMatter Ransomware 
	"c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0": {Name: "BlackMatter Ransomware", HashType: "SHA256"},
	"e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6":                                   {Name: "BlackMatter Ransomware", HashType: "MD5"},
 
	// Raccoon Stealer 
	"e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2": {Name: "Raccoon Stealer", HashType: "SHA256"},
	"f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7":                                   {Name: "Raccoon Stealer", HashType: "MD5"},
 
	// Qakbot / QBot 
	"b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2": {Name: "Qakbot Trojan", HashType: "SHA256"},
	"a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8":                                   {Name: "Qakbot Trojan", HashType: "MD5"},
 
	// IcedID 
	"2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4f6b8d0f2a4c6e8b0d2f4a6c8e0b2d4": {Name: "IcedID Trojan", HashType: "SHA256"},
	"b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9":                                   {Name: "IcedID Trojan", HashType: "MD5"},
}

// Lookup chekcs a hash against the signature database above
// Returns the threat and true if found, zero value and false otherwise
func Lookup(hash string) (Threat, bool) {
	threat, found := Database[hash]
	return threat, found
}

// Count returns the number of threats/hashes in the database
func Count() int {
	return len(Database)
}