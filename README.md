# Jenkins External Monitor Job Plugin
[![Jenkins Plugin](https://img.shields.io/jenkins/plugin/v/external-monitor-job.svg)](https://plugins.jenkins.io/external-monitor-job)
[![Jenkins Plugin Installs](https://img.shields.io/jenkins/plugin/i/external-monitor-job.svg?color=blue)](https://plugins.jenkins.io/external-monitor-job)

Adds the ability to monitor the result of externally executed jobs.

Jenkins is useful for monitoring the non-interactive execution of
processes, such as cron jobs, procmail, inetd-launched processes. Often
those tasks are completely unmonitored (which makes it hard for you to
notice when things go wrong), or they send e-mails constantly regardless
of the success or failure (which results into the same situation as
you'll quickly start ignoring them anyway.) Using Jenkins enables you to
monitor a large number of such tasks with little overhead.

## Setting up a project

Create a new job and choose "Monitor an external job" as the job type.

## Monitoring an execution

Once you have set up a project, you can monitor an execution with the launcher bundled in this plugin.
It only needs a Java 17+ runtime and the plugin's jar; it does not need `jenkins-core`.

1. Get the plugin jar. Either extract `WEB-INF/lib/external-monitor-job.jar` from `external-monitor-job.hpi`
   (an `.hpi` is a zip file), or copy it from `plugins/external-monitor-job/WEB-INF/lib/` in the Jenkins data directory.
2. Set `JENKINS_HOME` to the URL of your Jenkins (not a directory) and run:

```
$ export JENKINS_HOME=http://user:pw@myserver.acme.org/path/to/jenkins/
$ java -cp /path/to/external-monitor-job.jar hudson.model.ExternalJobLauncher "job name" <program arg1 arg2...>
```

On Windows:

```
> set JENKINS_HOME=http://user:pw@myserver.acme.org/path/to/jenkins/
> java -cp \path\to\external-monitor-job.jar hudson.model.ExternalJobLauncher "job name" cmd.exe /c <program arg1 arg2...>
```

Unless your Jenkins job has build permission for guest users, include the `username:password@` portion of the URL
(an API token works as the password).
You can copy the jar to other machines if you want to monitor jobs that are run there.

stdout and stderr of the program will be recorded, and a non-zero exit
code will be considered as a failure.

The older `java -jar jenkins-core-*.jar` form still works for now, but it is deprecated and will be removed from Jenkins core.

## Monitoring cron jobs

To monitor a cron job, simply run the above set up from your cron
script. To avoid receiving e-mails from cron daemon, you might want to
write something like:

    JENKINS_HOME=http://myserver.acme.org/path/to/jenkins/
    0 * * * *     export JENKINS_HOME=$JENKINS_HOME; java -cp external-monitor-job.jar hudson.model.ExternalJobLauncher "backup" backup.sh 2>&1 > /dev/null

Note that you can also move the cron job itself to Jenkins by using
[free-style software
project](https://wiki.jenkins.io/display/JENKINS/Building+a+software+project),
which would also allow you to manually execute the job outside the
scheduled executions.

## Submit a run programmatically

The above command submits the execution and its result by sending XML to
HTTP. This means you can submit an execution record from any program, as
long as you follow the same XML format.

The format is explained below:

    <run>
      <log encoding="hexBinary">...hex binary encoded console output...</log>
      <result>... integer indicating the error code. 0 is success and everything else is failure</result>
      <duration>... milliseconds it took to execute this run ...</duration>
      <displayName>... The name to be displayed rather than the build number ...</displayName>
      <description>... Description of the build ...</description>
    </run>

The `duration` element is optional, since 1.429 `displayName` and
`description` can also optionally be appended, these three elements can
be in any order, but must appear after log and result in that order.
Console output is hexBinary encoded so that you can pass in any control
characters that are otherwise disallowed in XML.

The above XML needs to be sent to
`http://myhost/jenkins/job/_jobName_/postBuildResult`.

A simple example using curl would be (using no real data; the sequence
`4142430A` encodes a console output of `ABC` plus a trailing line feed
symbol):

    $ curl -X POST -d '<run><log encoding="hexBinary">4142430A</log><result>0</result><duration>2000</duration></run>' \
    http://user:pass@myhost/jenkins/job/_jobName_/postBuildResult

## Submit a run per CLI

The easiest option is for the execution can be submitted per CLI/ssh
command. The gzipped log file can be transported through pipe:

    $ cat result.log.gz | ssh jenkins set-external-build-result --display 7d552c4ba_Linux_tb21 --job buildbot --result 1 -b --duration 42 --log -

Sometimes build number is needed, as the calling program might need to
put an URL to the submitted build. The CLI command above returns the new
build number. The command above can be called programmatically from a
Java application. You can find a sample for it
[here](https://github.com/davido/gerrit-buildbot-plugin/blob/buildbot-2.5-plugin/src/main/java/org/libreoffice/ci/gerrit/buildbot/publisher/JenkinsLogPublisher.java).

## Version history

Please refer to the [changelog](CHANGELOG.md).
