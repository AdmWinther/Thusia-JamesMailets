package com.thusia.mailets;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.mail.Address;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.apache.james.core.MailAddress;
import org.apache.james.core.MaybeSender;
import org.apache.james.jdkim.DKIMVerifier;
import org.apache.james.jdkim.api.SignatureRecord;
import org.apache.james.jdkim.exceptions.FailException;
import org.apache.james.jspf.core.DNSServiceEnabled;
import org.apache.james.jspf.core.MacroExpand;
import org.apache.james.jspf.core.MacroExpandEnabled;
import org.apache.james.jspf.core.SPFCheckEnabled;
import org.apache.james.jspf.executor.SynchronousSPFExecutor;
import org.apache.james.jspf.impl.DNSServiceXBillImpl;
import org.apache.james.jspf.impl.DefaultTermsFactory;
import org.apache.james.jspf.impl.SPF;
import org.apache.james.jspf.parser.RFC4408SPF1Parser;
import org.apache.james.jspf.wiring.WiringServiceTable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Record;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import com.google.common.net.InternetDomainName;

/**
 * SPF, DKIM and DMARC evaluation shared by {@link DmarcSmtpHook} (rejects during the SMTP
 * session) and {@link DmarcCheck} (adds Authentication-Results; backstop).
 */
public final class DmarcEvaluator {
    private static final Logger LOGGER = LoggerFactory.getLogger(DmarcEvaluator.class);

    /** The outcome of one evaluation. */
    public static final class Result {
        public final String spf;
        public final String spfDomain;   // envelope sender domain, or null
        public final String dkim;
        public final String dkimDomain;  // d= of the first valid signature, or null
        public final String dmarc;       // pass, fail, none or temperror
        public final String fromDomain;  // the single From: domain, or null
        public final boolean accepted;   // dmarc=pass, or no DMARC record but an aligned SPF/DKIM pass

        Result(String spf, String spfDomain, String dkim, String dkimDomain, String dmarc, String fromDomain,
               boolean accepted) {
            this.spf = spf;
            this.spfDomain = spfDomain;
            this.dkim = dkim;
            this.dkimDomain = dkimDomain;
            this.dmarc = dmarc;
            this.fromDomain = fromDomain;
            this.accepted = accepted;
        }

        /**
         * Zero trust: accept only mail whose From: domain is authenticated. That is a DMARC
         * pass, or, when the domain publishes no DMARC record, an SPF or DKIM pass aligned
         * (relaxed, DMARC's default) with the From: domain. Reply-To and other headers the
         * sender writes freely are never taken as proof.
         */
        public boolean accepted() {
            return accepted;
        }

        /** The Authentication-Results value without the authserv-id. */
        public String authResults() {
            return "spf=" + spf + (spfDomain != null ? " smtp.mailfrom=" + spfDomain : "")
                    + "; dkim=" + dkim + (dkimDomain != null ? " header.d=" + dkimDomain : "")
                    + "; dmarc=" + dmarc + (fromDomain != null ? " header.from=" + fromDomain : "");
        }

        @Override
        public String toString() {
            return "DMARC " + dmarc + " for From: domain " + fromDomain + " (spf=" + spf + ", dkim=" + dkim + ")";
        }
    }

    private final SPF spf = synchronousSpf();

    /**
     * @param remoteIp the connecting IP
     * @param helo     the HELO/EHLO name (may be null)
     * @param sender   the envelope sender
     * @param msg      the message as received
     */
    public Result evaluate(String remoteIp, String helo, MaybeSender sender, MimeMessage msg) {
        String fromDomain = singleFromDomain(msg);

        String spfResult = "none";
        String spfDomain = null;
        if (sender.asOptional().isPresent()) {
            spfDomain = sender.get().getDomain().asString();
            spfResult = checkSpf(remoteIp, sender.asString(), helo);
        }

        List<String> dkimPassDomains = new ArrayList<>();
        String dkimResult = checkDkim(msg, dkimPassDomains);

        String dmarcResult;
        boolean accepted = false;
        if (fromDomain == null) {
            dmarcResult = "none"; // no single valid From: outside DMARC's scope
        } else {
            try {
                Map<String, String> record = findDmarcRecord(fromDomain);
                // No record: apply DMARC's alignment test with its defaults (relaxed).
                Map<String, String> tags = record == null ? Map.of() : record;
                boolean pass = dkimAligned(dkimPassDomains, fromDomain, tags)
                        || ("pass".equals(spfResult) && spfDomain != null
                            && aligned(spfDomain, fromDomain, "s".equals(tags.get("aspf"))));
                dmarcResult = record == null ? "none" : (pass ? "pass" : "fail");
                accepted = pass;
            } catch (TempError e) {
                LOGGER.warn("DMARC lookup failed for {}: {}", fromDomain, e.getMessage());
                dmarcResult = "temperror";
            }
        }
        return new Result(spfResult, spfDomain, dkimResult,
                dkimPassDomains.isEmpty() ? null : dkimPassDomains.get(0), dmarcResult, fromDomain, accepted);
    }

    // Same wiring as jSPF's DefaultSPF, but with the synchronous executor: the default
    // asynchronous one returns "none" for every check with the dnsjava in James 3.8.2.
    private static SPF synchronousSpf() {
        DNSServiceXBillImpl dns = new DNSServiceXBillImpl();
        WiringServiceTable wiring = new WiringServiceTable();
        wiring.put(DNSServiceEnabled.class, dns);
        MacroExpand macroExpand = new MacroExpand(dns);
        wiring.put(MacroExpandEnabled.class, macroExpand);
        RFC4408SPF1Parser parser = new RFC4408SPF1Parser(new DefaultTermsFactory(wiring));
        SPF spf = new SPF(dns, parser, macroExpand, new SynchronousSPFExecutor(dns));
        wiring.put(SPFCheckEnabled.class, spf);
        return spf;
    }

    private static String singleFromDomain(MimeMessage msg) {
        try {
            Address[] from = msg.getFrom();
            if (from == null || from.length != 1 || !(from[0] instanceof InternetAddress)) {
                return null;
            }
            return new MailAddress(((InternetAddress) from[0]).getAddress())
                    .getDomain().asString().toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    private String checkSpf(String remoteIp, String mailFrom, String helo) {
        try {
            String result = spf.checkSPF(remoteIp, mailFrom, helo).getResult();
            return result == null ? "none" : result.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            LOGGER.warn("SPF check failed: {}", e.getMessage());
            return "temperror";
        }
    }

    // Fills passDomains with the d= of every valid signature; returns the overall result.
    private static String checkDkim(MimeMessage msg, List<String> passDomains) {
        try {
            if (msg.getHeader("DKIM-Signature") == null) {
                return "none";
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            msg.writeTo(out);
            List<SignatureRecord> valid = new DKIMVerifier().verify(new ByteArrayInputStream(out.toByteArray()));
            if (valid != null) {
                for (SignatureRecord record : valid) {
                    passDomains.add(record.getDToken().toString().toLowerCase(Locale.ROOT));
                }
            }
            return passDomains.isEmpty() ? "fail" : "pass";
        } catch (FailException e) {
            return "fail";
        } catch (Exception e) {
            LOGGER.warn("DKIM check failed: {}", e.getMessage());
            return "temperror";
        }
    }

    private static boolean dkimAligned(List<String> passDomains, String fromDomain, Map<String, String> record) {
        boolean strict = "s".equals(record.get("adkim"));
        for (String d : passDomains) {
            if (aligned(d, fromDomain, strict)) {
                return true;
            }
        }
        return false;
    }

    // Relaxed: same organisational domain (mail.bank.com ~ bank.com). Strict: identical.
    private static boolean aligned(String a, String b, boolean strict) {
        return strict ? a.equalsIgnoreCase(b) : orgDomain(a).equalsIgnoreCase(orgDomain(b));
    }

    private static String orgDomain(String domain) {
        try {
            InternetDomainName name = InternetDomainName.from(domain);
            return name.isUnderPublicSuffix() ? name.topPrivateDomain().toString() : domain;
        } catch (IllegalArgumentException | IllegalStateException e) {
            return domain;
        }
    }

    /**
     * The DMARC record for the From: domain, or for its organisational domain if it has
     * none (where sp= applies). Returns its tags plus "policy" (the one that applies),
     * or null if neither has a record.
     */
    private static Map<String, String> findDmarcRecord(String fromDomain) throws TempError {
        Map<String, String> tags = lookupDmarc(fromDomain);
        boolean viaOrg = false;
        String org = orgDomain(fromDomain);
        if (tags == null && !org.equalsIgnoreCase(fromDomain)) {
            tags = lookupDmarc(org);
            viaOrg = true;
        }
        if (tags == null) {
            return null;
        }
        String policy = viaOrg && tags.containsKey("sp") ? tags.get("sp") : tags.get("p");
        tags.put("policy", policy == null ? null : policy.toLowerCase(Locale.ROOT));
        return tags;
    }

    private static Map<String, String> lookupDmarc(String domain) throws TempError {
        try {
            Lookup lookup = new Lookup("_dmarc." + domain + ".", Type.TXT);
            Record[] records = lookup.run();
            if (lookup.getResult() == Lookup.TRY_AGAIN) {
                throw new TempError("DNS lookup for _dmarc." + domain + " failed: " + lookup.getErrorString());
            }
            if (records == null) {
                return null;
            }
            for (Record r : records) {
                String txt = String.join("", ((TXTRecord) r).getStrings()).trim();
                if (txt.toLowerCase(Locale.ROOT).startsWith("v=dmarc1")) {
                    return parseTags(txt);
                }
            }
            return null;
        } catch (TempError e) {
            throw e;
        } catch (Exception e) {
            throw new TempError(e.getMessage());
        }
    }

    private static Map<String, String> parseTags(String txt) {
        Map<String, String> tags = new HashMap<>();
        for (String part : txt.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                tags.put(part.substring(0, eq).trim().toLowerCase(Locale.ROOT), part.substring(eq + 1).trim());
            }
        }
        return tags;
    }

    private static final class TempError extends Exception {
        TempError(String message) {
            super(message);
        }
    }
}
