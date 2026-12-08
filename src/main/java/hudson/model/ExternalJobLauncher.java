package hudson.model;

import edu.umd.cs.findbugs.annotations.NonNull;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.HttpRetryException;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * Command line entry point that runs a program and reports its result to an {@link ExternalJob}.
 *
 * <p>This replaces {@code hudson.Main} from Jenkins core. It only uses the JDK, so it can run
 * without Jenkins core on the classpath.
 *
 * <p>Usage: {@code java -cp external-monitor-job.jar hudson.model.ExternalJobLauncher <job-name> <command> <args...>}
 * with the {@code JENKINS_HOME} environment variable set to the Jenkins URL.
 */
public final class ExternalJobLauncher {

    /** Timeout in milliseconds for connections to Jenkins. */
    static final int TIMEOUT = Integer.getInteger(ExternalJobLauncher.class.getName() + ".timeout", 15000);

    private static final int MAX_REDIRECTS = 5;

    private ExternalJobLauncher() {}

    public static void main(String[] args) {
        try {
            System.exit(run(args));
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(-1);
        }
    }

    /** Validates the environment and arguments, then runs the command. Returns the exit code to use. */
    static int run(String[] args) throws Exception {
        String home = System.getenv("JENKINS_HOME");
        if (home == null) {
            home = System.getenv("HUDSON_HOME");
        }
        if (home == null) {
            System.err.println("JENKINS_HOME is not set.");
            return -1;
        }
        if (args.length < 2) {
            System.err.println("Usage: <job-name> <command> <args..>");
            return -1;
        }
        return remotePost(home, args);
    }

    /**
     * Runs a command and sends its result to the job.
     *
     * @param home Jenkins root URL, optionally with {@code user:password@}
     * @param args job name followed by the command and its arguments
     * @return the exit code of the command, or -1 if the job could not be reached
     */
    static int remotePost(@NonNull String home, @NonNull String[] args) throws Exception {
        String projectName = args[0];
        if (!home.endsWith("/")) {
            home = home + '/';
        }

        // check for authentication info
        String auth = URI.create(home).getUserInfo();
        if (auth != null) {
            auth = "Basic " + Base64.getEncoder().encodeToString(auth.getBytes(StandardCharsets.UTF_8));
        }

        { // check that the URL really is a Jenkins
            HttpURLConnection con = open(url(home), auth);
            con.connect();
            if (con.getResponseCode() != 200 || con.getHeaderField("X-Hudson") == null) {
                System.err.println(home + " is not Jenkins (" + con.getResponseMessage() + ")");
                return -1;
            }
        }

        String jobURL = home + "job/" + encodePath(projectName) + "/";

        { // check that the job exists and is an external job
            HttpURLConnection con = open(url(jobURL + "acceptBuildResult"), auth);
            con.connect();
            if (con.getResponseCode() != 200) {
                System.err.println(jobURL + " is not a valid external job ("
                        + con.getResponseCode() + " " + con.getResponseMessage() + ")");
                return -1;
            }
        }

        // get a crumb to pass the CSRF check
        String crumbField = null;
        String crumbValue = null;
        String sessionCookies = null;
        try {
            HttpURLConnection con = open(url(home
                    + "crumbIssuer/api/xml?xpath=concat(//crumbRequestField,%22:%22,//crumb)"), auth);
            String line;
            try (InputStream in = con.getInputStream()) {
                line = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
            }
            String[] components = line.split(":");
            if (components.length == 2) {
                crumbField = components[0];
                crumbValue = components[1];
            }
            sessionCookies = con.getHeaderField("Set-Cookie");
        } catch (IOException e) {
            // presumably this Jenkins does not use CSRF protection
        }

        // write the output to a temporary file first
        File tmpFile = File.createTempFile("jenkins", "log");
        try {
            int ret;
            try (OutputStream os = Files.newOutputStream(tmpFile.toPath());
                    Writer w = new OutputStreamWriter(os, StandardCharsets.UTF_8)) {
                w.write("<?xml version='1.1' encoding='UTF-8'?>");
                w.write("<run><log encoding='hexBinary' content-encoding='"
                        + Charset.defaultCharset().name() + "'>");
                w.flush();

                long start = System.currentTimeMillis();
                List<String> cmd = new ArrayList<>(Arrays.asList(args).subList(1, args.length));
                Process proc = new ProcessBuilder(cmd)
                        .redirectErrorStream(true)
                        .redirectInput(ProcessBuilder.Redirect.INHERIT)
                        .start();
                HexFormat hex = HexFormat.of();
                try (InputStream out = proc.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = out.read(buf)) != -1) {
                        System.out.write(buf, 0, n);
                        os.write(hex.formatHex(buf, 0, n).getBytes(StandardCharsets.US_ASCII));
                    }
                    System.out.flush();
                }
                ret = proc.waitFor();

                w.write("</log><result>" + ret + "</result><duration>"
                        + (System.currentTimeMillis() - start) + "</duration></run>");
            }

            URL location = url(jobURL + "postBuildResult");
            for (int redirects = 0; ; redirects++) {
                try {
                    HttpURLConnection con = open(location, auth);
                    if (crumbField != null && crumbValue != null) {
                        con.setRequestProperty(crumbField, crumbValue);
                        if (sessionCookies != null) {
                            con.setRequestProperty("Cookie", sessionCookies);
                        }
                    }
                    con.setDoOutput(true);
                    // do not buffer the whole body in memory
                    con.setFixedLengthStreamingMode(tmpFile.length());
                    con.setRequestProperty("Content-Type", "application/xml");
                    con.connect();
                    try (InputStream in = Files.newInputStream(tmpFile.toPath());
                            OutputStream post = con.getOutputStream()) {
                        in.transferTo(post);
                    }
                    if (con.getResponseCode() != 200 && con.getErrorStream() != null) {
                        con.getErrorStream().transferTo(System.err);
                    }
                    return ret;
                } catch (HttpRetryException e) {
                    if (e.getLocation() != null && redirects < MAX_REDIRECTS) {
                        location = url(e.getLocation());
                        continue;
                    }
                    throw e;
                }
            }
        } finally {
            Files.deleteIfExists(tmpFile.toPath());
        }
    }

    /** Percent-encodes a job name, mapping {@code folder/job} to {@code folder/job/job}-style URL segments. */
    static String encodePath(String name) {
        StringBuilder sb = new StringBuilder();
        for (String segment : name.split("/", -1)) {
            if (sb.length() > 0) {
                sb.append("/job/");
            }
            sb.append(URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return sb.toString();
    }

    private static URL url(String spec) throws IOException {
        return URI.create(spec).toURL();
    }

    private static HttpURLConnection open(URL url, String auth) throws IOException {
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setReadTimeout(TIMEOUT);
        c.setConnectTimeout(TIMEOUT);
        if (auth != null) {
            c.setRequestProperty("Authorization", auth);
        }
        return c;
    }
}
