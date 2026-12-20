/* =====================================================================
   Writing section — post list.

   To add a post, add an object to the POSTS array below (newest first):

     {
       date: "Jan 2027",    // short label, shown on the left
       title: "Post title", // the main line
       excerpt: "One or two sentences shown under the title.",
       url: "https://..."   // link target — a full URL, or "/posts/my-post.html"
                             // for a page you add inside this site
     }

   For a post page inside this site, copy templates/post.html to
   src/assets/posts/my-post.html, fill in the marked slots (title,
   description, og:url, date, content), then point an entry here.
   See README → "Edit the content".

   The Writing section on index.html renders itself from this list.
   Leave the array empty and the page shows a "nothing yet" state.
   ===================================================================== */
window.POSTS = [
  {
    date: "Dec 2026",
    title: "Hello, and why this site is built by hand",
    excerpt: "No frameworks, no build step, one small Worker. A note on how this site is made, and what the analytics actually measure.",
    url: "/posts/hello",
  },
];
