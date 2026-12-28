package com.thusia.mailets;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.mail.Address;
import javax.mail.MessagingException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.apache.james.core.MailAddress;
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
import org.apache.mailet.Attribute;
import org.apache.mailet.Mail;
import org.apache.mailet.base.GenericMailet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Record;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import com.google.common.net.InternetDomainName;

/**
 * Inbound DMARC check (Finding #39).
 *
 * <p>For mail received from outside, it evaluates SPF (jSPF, on the connecting IP and the
 * envelope sender) and DKIM (jDKIM), looks up the {@code From:} domain's DMARC record and
 * checks alignment.
 *
 * <p><b>Zero trust:</b> only mail that passes DMARC is delivered. Every other result is
 * dropped silently (never delivered, never forwarded, never bounced, since a bounce would
 * go to the forged sender): {@code fail} whatever the domain's policy, {@code none} (the
 * domain has no DMARC record, or the mail has no single valid {@code From:}) and
 * {@code temperror} (DNS lookup failed). Passing mail gets an
 * {@code Authentication-Results} header and goes on.
 *
 * <p>Skipped: mail from authenticated users, mail created by mailets (e.g. the forwards
 * of {@link ForwardAsMask}) and mail from the loopback address. Not implemented:
 * reporting (rua/ruf).
 *
 * <p>Place it in the {@code transport} processor, before {@code ForwardAsMask}:
 * <pre>
 * &lt;mailet match="RecipientIsLocal" class="com.thusia.mailets.DmarcCheck"&gt;
 *     &lt;authservId&gt;example.com&lt;/authservId&gt;  (required)
 * &lt;/mailet&gt;
 * </pre>
 */
public class DmarcCheck extends GenericMailet {
    private static final Logger LOGGER = LoggerFactory.getLogger(DmarcCheck.class);
    private static final String AR_HEADER = "Authentication-Results";

    private String authservId;
    private SPF spf;

    @Override
    public void init() throws MessagingException {
        String id = getInitParameter("authservId");
        if (id == null || id.isBlank()) {
            throw new MessagingException("DmarcCheck: the authservId parameter is required");
        }
        authservId = id.trim();
        spf = synchronousSpf();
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

    @Override
    public void service(Mail mail) throws MessagingException {
        if (isInternal(mail)) {
            return;
        }
        MimeMessage msg = mail.getMessage();
        String fromDomain = singleFromDomain(msg);

        String spfResult = "none";
        String spfDomain = null;
        if (mail.hasSender()) {
            spfDomain = mail.getMaybeSender().get().getDomain().asString();
            spfResult = checkSpf(mail);
        }

        List<String> dkimPassDomains = new ArrayList<>();
        String dkimResult = checkDkim(msg, dkimPassDomains);

        String dmarcResult;
        if (fromDomain == null) {
            dmarcResult = "none"; // no single valid From: outside DMARC's scope
        } else {
            try {
                Map<String, String> record = findDmarcRecord(fromDomain);
                if (record == null) {
                    dmarcResult = "none";
                } else {
                    boolean pass = dkimAligned(dkimPassDomains, fromDomain, record)
                            || ("pass".equals(spfResult) && spfDomain != null
                                && aligned(spfDomain, fromDomain, "s".equals(record.get("aspf"))));
                    dmarcResult = pass ? "pass" : "fail";
                }
            } catch (TempError e) {
                LOGGER.warn("DMARC lookup failed for {}: {}", fromDomain, e.getMessage());
                dmarcResult = "temperror";
            }
        }

        // Zero trust: anything that is not a DMARC pass is dropped silently.
        if (!"pass".equals(dmarcResult)) {
            LOGGER.warn("DMARC {} for From: domain {} (spf={}, dkim={}) from {}: dropped",
                    dmarcResult, fromDomain, spfResult, dkimResult, mail.getRemoteAddr());
            mail.setState(Mail.GHOST);
            return;
        }

        // Replace any Authentication-Results claiming to be ours (a sender could forge one).
        String[] existing = msg.getHeader(AR_HEADER);
        if (existing != null) {
            msg.removeHeader(AR_HEADER);
            for (String value : existing) {
                if (!isOurs(value)) {
                    msg.addHeader(AR_HEADER, value);
                }
            }
        }
        msg.addHeader(AR_HEADER, authservId
                + "; spf=" + spfResult + (spfDomain != null ? " smtp.mailfrom=" + spfDomain : "")
                + "; dkim=" + dkimResult + (dkimPassDomains.isEmpty() ? "" : " header.d=" + dkimPassDomains.get(0))
                + "; dmarc=" + dmarcResult + (fromDomain != null ? " header.from=" + fromDomain : ""));
        msg.saveChanges();
    }

    // Our own and internally generated mail is not checked.
    private boolean isInternal(Mail mail) {
        if (mail.getAttribute(Mail.SMTP_AUTH_USER).isPresent()) {
            return true;
        }
        if (mail.getAttribute(Mail.SENT_BY_MAILET_ATTRIBUTE.getName()).isPresent()) {
            return true;
        }
        String ip = mail.getRemoteAddr();
        return ip == null || ip.startsWith("127.") || ip.equals("::1");
    }

    private String singleFromDomain(MimeMessage msg) {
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

    private String checkSpf(Mail mail) {
        try {
            String helo = mail.getAttribute(Mail.SMTP_HELO)
                    .map(Attribute::getValue).map(v -> String.valueOf(v.value()))
                    .orElse(mail.getRemoteHost());
            String result = spf.checkSPF(mail.getRemoteAddr(), mail.getMaybeSender().asString(), helo).getResult();
            return result == null ? "none" : result.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            LOGGER.warn("SPF check failed: {}", e.getMessage());
            return "temperror";
        }
    }

    // Fills passDomains with the d= of every valid signature; returns the overall result.
    private String checkDkim(MimeMessage msg, List<String> passDomains) {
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

    private boolean dkimAligned(List<String> passDomains, String fromDomain, Map<String, String> record) {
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
    private Map<String, String> findDmarcRecord(String fromDomain) throws TempError {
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

    private Map<String, String> lookupDmarc(String domain) throws TempError {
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

    private boolean isOurs(String arValue) {
        String v = arValue.trim();
        return v.regionMatches(true, 0, authservId, 0, authservId.length())
                && (v.length() == authservId.length() || v.charAt(authservId.length()) == ';'
                    || Character.isWhitespace(v.charAt(authservId.length())));
    }

    private static final class TempError extends Exception {
        TempError(String message) {
            super(message);
        }
    }

    @Override
    public String getMailetInfo() {
        return "Thusia DmarcCheck: inbound SPF/DKIM/DMARC; drops DMARC failures under reject/quarantine";
    }
}
