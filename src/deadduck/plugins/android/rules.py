"""What the names and texts in the code of an Android app suggest."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    claim: str
    level: str
    attack: tuple[str, ...]
    needs: tuple[re.Pattern[str], ...]  # each must match something


def rule(claim: str, level: str, attack: str, *needs: str) -> Rule:
    return Rule(claim, level, tuple(attack.split()), tuple(re.compile(need) for need in needs))


# Methods, written like "Ljava/lang/Runtime;->exec". A service of the app that builds on one of
# Android's brings the name of its own class, so some are known by the method alone.
SCREEN = r"->getRootInActiveWindow$"
TOUCH = r"->(?:dispatchGesture|performGlobalAction)$"
METHODS = [
    rule(
        "Can read the screen and press buttons in other apps",
        "low/medium",
        "T1453",
        SCREEN,
        TOUCH,
    ),
    rule(
        "Can control the screen and send its picture elsewhere, as remote control does",
        "medium/medium",
        "T1453 T1513",
        SCREEN,
        TOUCH,
        r"^Landroid/media/projection/MediaProjection;->createVirtualDisplay$",
    ),
    rule(
        "Can control the screen and send text messages",
        "medium/medium",
        "T1453 T1582",
        SCREEN,
        TOUCH,
        r"^Landroid/telephony/SmsManager;->send(?:Multipart)?TextMessage$",
    ),
    rule(
        "Can send text messages",
        "low/medium",
        "T1582",
        r"^Landroid/telephony/SmsManager;->send(?:Multipart)?TextMessage$",
    ),
    rule(
        "Can lock the phone, change its PIN or erase it",
        "low/medium",
        "T1629.002",
        r"^Landroid/app/admin/DevicePolicyManager;->(?:lockNow|resetPassword\w*|wipeData)$",
    ),
    rule(
        "Can run code that is only in memory, and never in a file",
        "low/medium",
        "T1407",
        r"^Ldalvik/system/InMemoryDexClassLoader;-><init>$",
    ),
    rule(
        "Can load more code while it runs",
        "low/low",
        "T1407",
        r"^Ldalvik/system/(?:DexClassLoader|DexFile);->(?:<init>|loadDex)$",
    ),
]
TEXTS = [
    rule(
        "Sends data to a Telegram bot, as programs that steal do",
        "medium/medium",
        "T1437.001 T1646",
        r"api\.telegram\.org/bot",
    ),
    rule(
        "Redirects phone calls",
        "medium/medium",
        "T1616",
        r"^(?:tel:)?\*{1,2}(?:21|61|62|67|002|004)\*",
    ),
    rule(
        "Asks for money to give files or the phone back",
        "high/medium",
        "T1471",
        r"(?i)\byour (?:files|data|documents|phone|device)\b.{0,80}"
        r"\b(?:encrypted|locked|stolen|blocked)\b",
        r"(?i)\bbitcoin\b|\bmonero\b|\.onion\b|\bpay(?:ment)? .{0,40}(?:unlock|decrypt)",
    ),
    rule(
        "Uses this phone to make cryptocurrency",
        "high/medium",
        "T1496",
        r"stratum\+(?:tcp|ssl|tls)://",
    ),
    rule(
        "Runs commands as administrator of the phone",
        "low/low",
        "T1404",
        r"^su -c |^/system/x?bin/su$",
    ),
]
# Banks, payment and money apps in many countries. Hardly any program names several of them,
# except those that lay a false sign-in page over them.
MONEY = frozenset(
    [
        "com.chase.sig.android",
        "com.wf.wellsfargomobile",
        "com.infonow.bofa",
        "com.citi.citimobile",
        "com.konylabs.capitalone",
        "com.usbank.mobilebanking",
        "com.paypal.android.p2pmobile",
        "com.venmo",
        "com.coinbase.android",
        "com.binance.dev",
        "piuk.blockchain.android",
        "com.wallet.crypto.trustapp",
        "io.metamask",
        "com.garanti.cepsubesi",
        "com.akbank.android.apps.akbank_direkt",
        "com.ykb.android",
        "com.ziraat.ziraatmobil",
        "com.finansbank.mobile.cepsube",
        "com.tmobtech.halkbank",
        "com.vakifbank.mobile",
        "de.commerzbanking.mobil",
        "com.db.pwcc.dbmobile",
        "de.comdirect.android",
        "de.fiducia.smartphone.android.banking.vr",
        "com.starfinanz.smob.android.sfinanzstatus",
        "es.bancosantander.apps",
        "com.bbva.bbvacontigo",
        "es.lacaixa.mobile.android.newwapicon",
        "com.bankinter.launcher",
        "com.unicredit",
        "posteitaliane.posteapp.apppostepay",
        "com.latuabancaperandroid",
        "com.lynxspa.bancopopolare",
        "com.barclays.android.barclaysmobilebanking",
        "uk.co.hsbc.hsbcukmobilebanking",
        "com.grppl.android.shell.CMBlloydsTSB73",
        "com.grppl.android.shell.halifax",
        "com.rbs.mobile.android.natwest",
        "uk.co.santander.santanderUK",
        "com.revolut.revolut",
        "pl.pkobp.iko",
        "pl.mbank",
        "eu.eleader.mobilebanking.pekao",
        "pl.ing.mojeing",
        "com.commbank.netbank",
        "au.com.nab.mobile",
        "org.westpac.bank",
        "com.anz.android.gomoney",
        "com.sbi.SBIFreedomPlus",
        "com.csam.icici.bank.imobile",
        "com.snapwork.hdfc",
        "com.axis.mobile",
        "com.bradesco",
        "com.itau",
        "br.com.bb.android",
        "fr.creditagricole.androidapp",
        "net.bnpparibas.mescomptes",
        "com.boursorama.android.clients",
        "com.caisseepargne.android.mobilebanking",
        "mobi.societegenerale.mobile.lappli",
    ]
)
MANY_MONEY = 5
