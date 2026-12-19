"""Crypto wallets: addresses, private keys and seed phrases.

Every value below is a fake made from hashes of "omna fake ..." text, with a
correct checksum where the coin has one. None belongs to anyone.
"""

import pytest

from omna_plugin.engine import MaskingSession

ADDRESSES = [
    ("Bitcoin", "1JbJgm5Z4JJrRmPQzxtq1SBpT1BbrsGiAs"),
    ("Bitcoin taproot", "bc1pj6masuy7xeulcm265xjrgu3mz8ckewfxav9ydhjcpdtjlqkf6x4sy2gxgx"),
    ("Litecoin", "LMfvY7ZR8fCBcYqzR7QmkUXWjUUP9J9hfh"),
    ("Litecoin segwit", "ltc1qyevztu6fqflupcwgj3mrrt7uj6tkez0z9mvvx3"),
    ("Dogecoin", "D8R7pqP6skgrDmCnC9FkaWT9vDP4AeyyoT"),
    ("TRON USDT", "THgoVmEhbknSrkydRdbwJxdLYK7mf7Svaf"),
    ("Zcash", "t1JFTrSdJT51BoT6aVV1Bff3DC4XerDHpPP"),
    ("Zcash shielded", "zs1c87v6vj4dcq7sn3xgfvw7r0wjw8utv543srtt7hjs0ta7ntme693hqnjyx06lf275y5aqfr2hdd"),
    ("XRP", "rH8AdAo9sDPKY8GbQNVUTbHoaUqijtWFK5"),
    ("Bitcoin Cash", "bitcoincash:qr5uupm39rcc2q64e78nk674c62zexps8usfs2ltuf"),
    ("BNB Beacon", "bnb1yqls269tyxh3dsuymq6cucek7ht9tjudam4drv"),
    ("Avalanche X-chain", "X-avax1cx57sx0qkhc73me4k0v3aa5mx3ca6pelpqhuqp"),
    ("Cronos", "cro1xe69rxgcu7ygej462uuq2rt9wvka9ej9ycrmpz"),
    ("Cardano", "addr1q8pr3u7md2hfce4ueawlx2dqnz2xfc7y2j753h0rcgjkgl42p7mgxmqejs2xtp4yuzsd5w40k8y84ucdtga5k7d3c6wswjm335"),
    ("Stellar", "GCIQGLIQN3XGJFNCWPQ2F6WAFCKBMWMZDRSKMEZYEBVIIWYX6CY3BMJV"),
    ("TON", "EQBvHPVsUmGZI_Fc9-RjhLgpNz5A60ohlxCdseZRediw1nY_"),
    ("Polkadot", "15mwy11sQKrFhyCrT6eqjwoS3oqTCdAKaLw8yNvDf8qdbfMn"),
    ("Bittensor", "5DBryunh3bNN4C58P5JUcWkmbP9CnbQdU8WcSNwBoG9Eq15T"),
    ("Solana", "2ScAwkLHWQN95MyVUBFQHU2XBPF7cKPXk9QTe3Cn7M9z"),
    ("Monero", "42EPiGFJRtEnRx7C5SwtNZTM9K41m3QtRyrcV4a9uqDwwzh9cVedh8mocuxcsZZaiYfPVAC2Ev15B9KmUp3KwX4Zm4U7dcs"),
    ("NEAR", "omna-fake-wallet.near"),
    ("Canton", "omnafake::1220e73446121b18b290968ad2cce501678b52a06c37d0142edcb199798de7e636fc"),
    ("Hedera", "0.0.4815162"),
    ("Bitcoin xpub", "xpub661MyMwAqRbcGqwebSHKztUD16rPYJZCaQUEpoibRVFJhPzts6uRB7frJQ438JFkkS6uhDyE6rQk3yncV3smhyx78M72xggRwDGpibyJcPk"),
]

KEYS = [
    ("bitcoin WIF key", "L3hG1Y6aJVGtgaLp6XgvVkPLTzbSsfgH8oEtUdSXwqQXDie1vpYa"),
    ("litecoin WIF key", "T9g7WmBbX2KQSoAfA7WCg9NRtZNYN3kAfAAURXp91me1zsfpFwLL"),
    ("xprv key", "xprv9s21ZrQH143K4MsBVQkKdkXUT51u8qqMDBYe2RJys9iKpbfkKZbAdKMNT9NFHnqXooiM6wuumKWQB1KqJPErf9JM7updrpjVd47RG1eoG94"),
    ("ethereum private key", "0x7c784ae0c0d7c22d0d424e7462fdff7184ef812a49720d6b86107099aadd6d06"),
    ("stellar secret", "SBDH7XDCOASYYI4T37JQXPSYYK4VJLDFJ4RTHZ6IDXQ36HPQXYD5JTMX"),
    ("xrp secret", "ssAF7Pb8sbLMe1xjULa2MkWNr94RQ"),
    ("solana secret key", "ZFSMLeZ4UARYpPrEaQYebLUNEMc4wKH5Xw8y3h1nBfD3bhwovr9PyygN38HQacdVudF9kVYbnHATYLdkC791f6p"),
    ("near key", "ed25519:2YEn8AuNEbhU9eLLrRTnb9dq5Vub56EpR7AJ4UVzurdEDUEtCKZqTBRJX7L49Vty2jAnt6tYXzaAJczs1mWdyKWu"),
    ("sui key", "suiprivkey1qr2gkv9tpv297ejkcq5eqzstdjl4denmpppakfnaty3v8kqjg7mwvthhypm"),
    ("cardano key", "ed25519_sk1xme953s4ncdlrhfw8k2vstmx606gtjghl3xu8ljx2dyzqew9xj2s8xa62r"),
    ("hedera key", "302e020100300506032b6570042204203275ffd47d627a05f5bee612f12f0488bb64c0c881a24e34a33b67412d7f3113"),
]

PHRASE = "sibling sorry current present high vacant rug leader key mountain impulse expect"


@pytest.mark.parametrize("coin,address", ADDRESSES)
def test_wallet_addresses_are_masked(coin: str, address: str) -> None:
    result = MaskingSession().mask_text(f"Please send the {coin} to {address} before Friday.")
    assert address not in result.masked
    assert result.masked.startswith(f"Please send the {coin} to ")
    assert result.masked.endswith(" before Friday.")


@pytest.mark.parametrize("kind,key", KEYS)
def test_private_keys_are_masked(kind: str, key: str) -> None:
    result = MaskingSession().mask_text(f"my {kind} is {key} ok")
    assert key not in result.masked
    assert result.masked.startswith(f"my {kind} is ")


def test_seed_phrase_is_masked_and_its_label_stays() -> None:
    result = MaskingSession().mask_text(f"seed phrase: {PHRASE}\nthanks")
    assert "sibling" not in result.masked and "expect" not in result.masked
    assert result.masked.startswith("seed phrase: ")
    assert result.masked.endswith("\nthanks")


@pytest.mark.parametrize(
    "text",
    [
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 fixed the build",
        "request id 123e4567-e89b-12d3-a456-426614174000 failed",
        "sha256 of the file: 7c784ae0c0d7c22d0d424e7462fdff7184ef812a49720d6b86107099aadd6d06",
        "eleven words: sibling sorry current present high vacant rug leader key mountain impulse",
        "see wallet.near.org for help",
    ],
)
def test_lookalikes_are_left_alone(text: str) -> None:
    assert MaskingSession().mask_text(text).masked == text
