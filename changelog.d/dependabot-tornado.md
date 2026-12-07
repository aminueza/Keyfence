- The Docker image no longer installs tornado. mitmproxy requires it, but
  only `mitmweb` and the console UI import it, and the image starts
  `mitmdump`. This removes the tornado advisories GHSA-r4j5-9xpp-3985,
  GHSA-pcg2-g6cj-q92c, GHSA-5cjw-f85j-cv6r and GHSA-pw9p-v7r6-gx4p from the
  image while mitmproxy does not allow tornado 6.6. The build runs
  `pip check` and fails for any other missing or broken requirement.
