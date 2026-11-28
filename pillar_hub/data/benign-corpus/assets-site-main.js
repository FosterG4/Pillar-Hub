/*!
 * Site main script
 */
(function ($) {
  'use strict';

  $(function () {
    // Sticky header on scroll.
    var $header = $('.site-header');
    var lastScroll = 0;

    $(window).on('scroll', function () {
      var current = $(this).scrollTop();
      $header.toggleClass('is-stuck', current > 80);
      lastScroll = current;
    });

    // Mobile navigation toggle.
    $('.nav-toggle').on('click', function (event) {
      event.preventDefault();
      $('body').toggleClass('nav-open');
      $(this).attr('aria-expanded', $('body').hasClass('nav-open'));
    });

    // Lazy-load images below the fold.
    if ('IntersectionObserver' in window) {
      var observer = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (!entry.isIntersecting) return;
          var img = entry.target;
          if (img.dataset.src) {
            img.src = img.dataset.src;
          }
          observer.unobserve(img);
        });
      });
      document.querySelectorAll('img[data-src]').forEach(function (img) {
        observer.observe(img);
      });
    }
  });
})(jQuery);
