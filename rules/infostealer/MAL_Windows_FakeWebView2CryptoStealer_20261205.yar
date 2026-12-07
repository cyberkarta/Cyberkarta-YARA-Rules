rule MAL_Windows_FakeWebView2CryptoStealer_20261205
{
    meta:
        author      = "Cyberkarta - leosycthe"
        date        = "2026-12-07"
        description = "Detects a fake crypto-wallet desktop client (project name 'Desktop_Client') masquerading as a Microsoft Edge WebView2 installer, using an EtherHiding-style C2 (retrieves config via an eth_call to a specific BSC testnet smart contract) and enumerating browser/crypto-wallet companion apps (Opera/Opera GX, OneKey hardware wallet). Observed in internal dynamic analysis (2026-12-05) -- confirmed malicious (malscore 9.0) and independently flagged by a public community rule for embedded crypto wallet browser-extension IDs."
        reference   = "Internal dynamic-analysis sandbox, 2026-12-05; all strings below confirmed present in the static (pre-execution) file via direct grep, not only in memory"
        license     = "DRL-1.1"
        hash        = "e8e3c77de23489290947558d68bd739260c5832acc18d79c2f033ae49e2e0c68"

    strings:
        // Developer PDB path -- highly distinctive build artifact (dev's own typo "Develoment")
        $x1 = "C:\\Users\\m c\\Desktop\\ALL\\Develoment\\Desktop_Client\\actual\\Release\\WebView2GettingStarted.pdb" ascii fullword

        // EtherHiding-style C2: this specific BSC testnet contract address
        $x2 = "0xD13Fa758d18aCff16648D35a657DF929341dc6c1" ascii fullword

        // Supporting signals (individually more generic -- public BSC testnet RPC domain,
        // standard Ethereum JSON-RPC method name, browser/wallet-app enumeration strings)
        $s1 = "bsc-testnet-dataseed.bnbchain.org" ascii
        $s2 = "eth_call" ascii fullword
        $s3 = "Opera GX Browser.lnk" ascii
        $s4 = "Opera Browser.lnk" ascii
        $s5 = "OneKey.exe" wide fullword

    condition:
        uint16(0) == 0x5a4d
        and filesize < 10MB
        and ( 1 of ($x*) or 3 of ($s*) )
}
