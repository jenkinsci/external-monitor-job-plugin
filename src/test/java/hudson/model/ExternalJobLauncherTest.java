package hudson.model;

import java.io.File;
import org.jvnet.hudson.test.HudsonTestCase;

/**
 * Runs {@link ExternalJobLauncher} against a live Jenkins and checks that the build shows up.
 */
public class ExternalJobLauncherTest extends HudsonTestCase {

    private static String java() {
        return new File(System.getProperty("java.home"), "bin/java").getAbsolutePath();
    }

    public void testSuccessfulCommand() throws Exception {
        ExternalJob p = jenkins.createProject(ExternalJob.class, "ok");
        int ret = ExternalJobLauncher.remotePost(getURL().toString(), new String[] {"ok", java(), "-version"});
        assertEquals(0, ret);
        ExternalRun b = p.getLastBuild();
        assertNotNull(b);
        assertEquals(Result.SUCCESS, b.getResult());
        assertTrue(getLog(b), getLog(b).contains("version"));
    }

    public void testFailingCommand() throws Exception {
        ExternalJob p = jenkins.createProject(ExternalJob.class, "fails");
        int ret = ExternalJobLauncher.remotePost(getURL().toString(), new String[] {"fails", java(), "--no-such-option"});
        assertTrue(ret != 0);
        ExternalRun b = p.getLastBuild();
        assertNotNull(b);
        assertEquals(Result.FAILURE, b.getResult());
    }

    public void testUnknownJob() throws Exception {
        assertEquals(-1, ExternalJobLauncher.remotePost(getURL().toString(), new String[] {"missing", java(), "-version"}));
    }

    public void testEncodePath() {
        assertEquals("a%20b", ExternalJobLauncher.encodePath("a b"));
        assertEquals("folder/job/sub", ExternalJobLauncher.encodePath("folder/sub"));
    }
}
