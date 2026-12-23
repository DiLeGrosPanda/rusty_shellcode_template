macro_rules! obf_str {
    ($s:expr) => {{
        const KEY: u8 = 0x42;
        const LEN: usize = $s.len();
        const fn xor_encode<const N: usize>(s: &[u8]) -> [u8; N] {
            let mut buf = [0u8; N];
            let mut i = 0;
            while i < s.len() {
                buf[i] = s[i] ^ KEY;
                i += 1;
            }
            buf
        }
        #[unsafe(link_section = ".text")]
        static OBFUSCATED: [u8; LEN] = xor_encode::<LEN>($s);
        let mut buf = [0u8; LEN];
        for i in 0..LEN {
            buf[i] = OBFUSCATED[i] ^ KEY;
        }
        buf
    }};
}

macro_rules! obf_wstr {
    ($s:expr) => {{
        const KEY: u16 = 0x4242;
        const LEN: usize = $s.len();
        const fn xor_encode_w<const N: usize>(s: &[u16]) -> [u16; N] {
            let mut buf = [0u16; N];
            let mut i = 0;
            while i < s.len() {
                buf[i] = s[i] ^ KEY;
                i += 1;
            }
            buf
        }
        #[unsafe(link_section = ".text")]
        static OBFUSCATED: [u16; LEN] = xor_encode_w::<LEN>($s);
        let mut buf = [0u16; LEN];
        let mut i = 0;
        while i < LEN {
            buf[i] = OBFUSCATED[i] ^ KEY;
            i += 1;
        }
        buf
    }};
}

pub(crate) use {obf_str, obf_wstr};
